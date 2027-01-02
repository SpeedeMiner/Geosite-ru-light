package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	retirement "github.com/SpeedeMiner/Geosite-ru-light/data"
	"golang.org/x/net/idna"
)

func loadMaintenanceExclusions(root string) ([]string, error) {
	seen := map[string]bool{}
	add := func(name string) {
		name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		if name == "" {
			return
		}
		seen[name] = true
		if ascii, err := idna.Lookup.ToASCII(name); err == nil && ascii != "" {
			seen[ascii] = true
		}
	}
	for _, name := range discoveryExcludedNames {
		add(name)
	}
	regPath := filepath.Join(root, "data", "retired-domains.json")
	if rawReg, err := os.ReadFile(regPath); err == nil {
		entries, err := retirement.Parse(rawReg)
		if err != nil {
			return nil, err
		}
		for host, row := range entries {
			if row.Status == "retired" {
				add(host)
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

func loadReviewedWeeklyHoldsList(root string) ([]string, error) {
	raw, err := os.ReadFile(filepath.Join(root, "tools", "ru-geosite-filter", "weekly_review.go"))
	if err != nil {
		return nil, err
	}
	holds, err := vpnHeldRoots(string(raw))
	if err != nil {
		return nil, err
	}
	sort.Strings(holds)
	return holds, nil
}

func rulesToOfficialCategories(cats map[string]rules) map[string]officialCategory {
	out := make(map[string]officialCategory, len(cats))
	for name, r := range cats {
		var full, suffix []string
		for h := range r.full {
			full = append(full, h)
		}
		for h := range r.roots {
			suffix = append(suffix, h)
		}
		sort.Strings(full)
		sort.Strings(suffix)
		out[name] = officialCategory{Full: full, Suffix: suffix}
	}
	return out
}

func loadOfficialPolicy(rollingPath, reviewPath, root string) (officialPolicy, error) {
	cats, err := formatCategories(rollingPath)
	if err != nil {
		return officialPolicy{}, err
	}
	if err := checkPublishedCategories(cats); err != nil {
		return officialPolicy{}, fmt.Errorf("unexpected rolling category inventory")
	}
	reviewsMap, err := loadReviewDecisions(reviewPath)
	if err != nil {
		return officialPolicy{}, err
	}
	reviews := make(map[string]string, len(reviewsMap))
	for h, d := range reviewsMap {
		reviews[h] = d.status
	}
	banned, err := loadMaintenanceExclusions(root)
	if err != nil {
		return officialPolicy{}, err
	}
	holds, err := loadReviewedWeeklyHoldsList(root)
	if err != nil {
		return officialPolicy{}, err
	}
	return officialPolicy{
		Categories: rulesToOfficialCategories(cats),
		Reviews:    reviews,
		Banned:     banned,
		Holds:      holds,
	}, nil
}

func atomicWriteFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func officialRunCommand(args []string) error {
	if len(args) != 3 {
		return fmt.Errorf("usage: geosite-delta official-intake run ROLLING CACHE OUTPUT")
	}
	rollingPath, cachePath, outputPath := args[0], args[1], args[2]
	regRaw, err := os.ReadFile("data/official-endpoint-sources.json")
	if err != nil {
		return err
	}
	regMap, err := officialRegistry(regRaw)
	if err != nil {
		return err
	}
	// Preserve registry source order from JSON.
	var regDoc struct {
		Sources []officialSource `json:"sources"`
	}
	if err := json.Unmarshal(regRaw, &regDoc); err != nil {
		return err
	}
	_ = regMap
	policy, err := loadOfficialPolicy(rollingPath, "data/v11-external-domain-review.tsv", ".")
	if err != nil {
		return err
	}
	classify, err := officialLevel0(policy)
	if err != nil {
		return err
	}
	cache := map[string]officialCacheEntry{}
	if info, err := os.Stat(cachePath); err == nil && info.Mode().IsRegular() && info.Size() <= 8*2*1024*1024 {
		if raw, err := os.ReadFile(cachePath); err == nil {
			var parsed map[string]officialCacheEntry
			if err := decodeStrictJSON(raw, &parsed); err == nil && parsed != nil {
				cache = parsed
			}
		}
	}
	report, updated := officialCollect(context.Background(), regDoc.Sources, cache, classify, officialFetch)
	rollingBytes, err := os.ReadFile(rollingPath)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(rollingBytes)
	report["rolling_sha256"] = hex.EncodeToString(sum[:])
	setEnvOrNil := func(key, envName string) {
		if v, ok := os.LookupEnv(envName); ok {
			report[key] = v
		} else {
			report[key] = nil
		}
	}
	setEnvOrNil("source_run", "GITHUB_RUN_ID")
	setEnvOrNil("source_attempt", "GITHUB_RUN_ATTEMPT")
	setEnvOrNil("source_sha", "GITHUB_SHA")
	setEnvOrNil("event", "GITHUB_EVENT_NAME")

	cacheBytes, err := json.MarshalIndent(updated, "", "  ")
	if err != nil {
		return err
	}
	cacheBytes = append(cacheBytes, '\n')
	if err := atomicWriteFile(cachePath, cacheBytes); err != nil {
		return err
	}
	reportBytes, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	reportBytes = append(reportBytes, '\n')
	if err := atomicWriteFile(outputPath, reportBytes); err != nil {
		return err
	}
	if sources, ok := report["sources"].([]map[string]any); ok {
		for _, row := range sources {
			fb, _ := json.Marshal(row["filtered"])
			reason := "none"
			if r, ok := row["reason"].(string); ok && r != "" {
				reason = r
			}
			extracted := 0
			if e, ok := row["extracted"].(int); ok {
				extracted = e
			}
			fmt.Printf("%v %v %v extracted %d filtered %s reason %s\n",
				row["id"], row["source_health"], row["candidates"], extracted, string(fb), reason)
		}
	}
	if cands, ok := report["candidates"].([]map[string]any); ok {
		for _, row := range cands {
			var sids []string
			if prov, ok := row["provenance"].([]map[string]any); ok {
				for _, p := range prov {
					if sid, ok := p["source_id"].(string); ok {
						sids = append(sids, sid)
					}
				}
			}
			fmt.Printf("Official endpoint candidate: %v sources: %s\n", row["rule"], strings.Join(sids, ","))
		}
	}
	fmt.Println(officialSourcesSummary(report))
	return nil
}
