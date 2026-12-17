package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"
)

const numberedRepo = "SpeedeMiner/Geosite-ru-light"
const numberedRegistry = "data/geosite-recovery-releases.json"
const numberedLock = "data/geosite-inputs.lock.json"
const numberedDAT = "geosite_RU.dat"
const numberedCheck = numberedDAT + ".sha256sum"
const numberedReceipt = "geosite_numbered_recovery.json"
const numberedMax = 16 * 1024 * 1024

var numberedTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+(\.[0-9]+)?$`)
var numberedNames = []string{numberedDAT, numberedCheck, "geosite_RU_categories.txt", "geosite_RU_hydra_appended_categories.txt", "geosite_RU_new_sources.txt"}

type numberedPin struct {
	Size int64  `json:"size"`
	SHA  string `json:"sha256"`
}
type numberedRelease struct {
	Commit string                 `json:"commit"`
	Assets map[string]numberedPin `json:"assets"`
}

// Preserve historical fields and exact JSON number values for append-only checks.
func numberedLogicalJSON(raw []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	return decoder.Decode(value)
}

func numberedStrictJSON(raw []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return fmt.Errorf("invalid trailing JSON")
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return err
	}
	var original, decoded any
	if numberedLogicalJSON(raw, &original) != nil || numberedLogicalJSON(canonical, &decoded) != nil || !reflect.DeepEqual(original, decoded) {
		return fmt.Errorf("invalid numbered recovery JSON fields")
	}
	return nil
}

func readNumberedRegistry(path string) (map[string]json.RawMessage, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var spec struct {
		Schema     int                        `json:"schema"`
		Repository string                     `json:"repository"`
		Releases   map[string]json.RawMessage `json:"releases"`
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &spec) != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != 3 || fields["schema"] == nil || fields["repository"] == nil || fields["releases"] == nil || spec.Schema != 1 || spec.Repository != numberedRepo || spec.Releases == nil {
		return nil, fmt.Errorf("invalid recovery registry")
	}
	return spec.Releases, nil
}

func readNumberedRelease(tag, path string) (numberedRelease, error) {
	var row numberedRelease
	if !numberedTag.MatchString(tag) {
		return row, fmt.Errorf("numbered release tag required")
	}
	registry, err := readNumberedRegistry(path)
	if err != nil {
		return row, err
	}
	raw, ok := registry[tag]
	if !ok {
		return row, fmt.Errorf("%s is not in the reviewed recovery registry", tag)
	}
	if err = numberedStrictJSON(raw, &row); err != nil {
		return row, err
	}
	if !lockedRevision.MatchString(row.Commit) {
		return row, fmt.Errorf("invalid source commit")
	}
	if len(row.Assets) != len(numberedNames) {
		return row, fmt.Errorf("incomplete recovery asset set")
	}
	for _, name := range numberedNames {
		p := row.Assets[name]
		if p.Size <= 0 || p.Size > numberedMax || !liveSHA.MatchString(p.SHA) {
			return row, fmt.Errorf("invalid asset pin: %s", name)
		}
	}
	return row, nil
}

func numberedPins(folder string) (map[string]numberedPin, error) {
	pins := map[string]numberedPin{}
	for _, name := range numberedNames {
		path := filepath.Join(folder, name)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
			return nil, fmt.Errorf("missing or invalid recovery asset: %s", name)
		}
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		h := sha256.New()
		n, err := io.Copy(h, file)
		closeErr := file.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if n != info.Size() {
			return nil, fmt.Errorf("recovery asset size changed: %s", name)
		}
		sha := fmt.Sprintf("%x", h.Sum(nil))
		pins[name] = numberedPin{info.Size(), sha}
	}
	raw, err := os.ReadFile(filepath.Join(folder, numberedCheck))
	if err != nil {
		return nil, err
	}
	if string(raw) != pins[numberedDAT].SHA+"  "+numberedDAT+"\n" {
		return nil, fmt.Errorf("recovery DAT checksum is not canonical")
	}
	return pins, nil
}

func stageNumberedRelease(tag, dest, source, registry string, download func(string, string, int64) error) (numberedRelease, error) {
	var row numberedRelease
	if err := storeDestinationAbsent(dest); err != nil {
		return row, err
	}
	row, err := readNumberedRelease(tag, registry)
	if err != nil {
		return row, err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dest), ".geosite-rollback-")
	if err != nil {
		return row, err
	}
	defer os.RemoveAll(tmp)
	stage := filepath.Join(tmp, "verified")
	if err = os.Mkdir(stage, 0755); err != nil {
		return row, err
	}
	for _, name := range numberedNames {
		p := row.Assets[name]
		output := filepath.Join(stage, name)
		if source == "" {
			err = download("https://github.com/"+numberedRepo+"/releases/download/"+tag+"/"+name, output, p.Size)
		} else {
			item := filepath.Join(source, name)
			info, e := os.Lstat(item)
			if e != nil || !info.Mode().IsRegular() || info.Size() != p.Size {
				return row, fmt.Errorf("local asset size or type mismatch: %s", name)
			}
			err = copyStoreObject(item, output, storeEntry{name: name, source: name, sha: p.SHA, size: p.Size})
		}
		if err != nil {
			return row, err
		}
		info, e := os.Lstat(output)
		if e != nil || !info.Mode().IsRegular() || info.Size() != p.Size {
			return row, fmt.Errorf("asset size or SHA-256 mismatch: %s", name)
		}
		sha, e := liveHash(output)
		if e != nil || sha != p.SHA {
			return row, fmt.Errorf("asset size or SHA-256 mismatch: %s", name)
		}
	}
	raw, err := os.ReadFile(filepath.Join(stage, numberedCheck))
	if err != nil {
		return row, err
	}
	if string(raw) != row.Assets[numberedDAT].SHA+"  "+numberedDAT+"\n" {
		return row, fmt.Errorf("DAT checksum file is inconsistent")
	}
	if err = storeDestinationAbsent(dest); err != nil {
		return row, err
	}
	return row, os.Rename(stage, dest)
}

func numberedAddedTags(base, current string) ([]string, error) {
	old, err := readNumberedRegistry(base)
	if err != nil {
		return nil, err
	}
	newer, err := readNumberedRegistry(current)
	if err != nil {
		return nil, err
	}
	for tag, raw := range old {
		var a, b any
		next, ok := newer[tag]
		if !ok || numberedLogicalJSON(raw, &a) != nil || numberedLogicalJSON(next, &b) != nil || !reflect.DeepEqual(a, b) {
			return nil, fmt.Errorf("historical recovery pins must not be changed or removed")
		}
	}
	var tags []string
	for tag := range newer {
		if _, ok := old[tag]; !ok {
			tags = append(tags, tag)
		}
	}
	sort.Strings(tags)
	if len(tags) > 4 {
		return nil, fmt.Errorf("too many new recovery tags in one PR")
	}
	return tags, nil
}

func numberedRemoteCommit(tag string, query func(...string) ([]byte, error)) (string, error) {
	if !numberedTag.MatchString(tag) {
		return "", fmt.Errorf("numbered release tag required")
	}
	ref := "refs/tags/" + tag
	raw, err := query("ls-remote", "--tags", "https://github.com/"+numberedRepo+".git", ref, ref+"^{}")
	if err != nil {
		return "", err
	}
	refs := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if line == "" && len(raw) == 0 {
			break
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 2 || (fields[1] != ref && fields[1] != ref+"^{}") || refs[fields[1]] != "" || !lockedRevision.MatchString(fields[0]) {
			return "", fmt.Errorf("invalid remote tag response")
		}
		refs[fields[1]] = fields[0]
	}
	if refs[ref] == "" {
		return "", fmt.Errorf("numbered release tag not found")
	}
	if refs[ref+"^{}"] != "" {
		return refs[ref+"^{}"], nil
	}
	return refs[ref], nil
}

func verifyNumberedRegistry(base, current string, remote func(string) (string, error), download func(string, string, int64) error, out io.Writer) error {
	tags, err := numberedAddedTags(base, current)
	if err != nil {
		return err
	}
	for _, tag := range tags {
		if err := func() error {
			row, err := readNumberedRelease(tag, current)
			if err != nil {
				return err
			}
			sha, err := remote(tag)
			if err != nil {
				return err
			}
			if sha != row.Commit {
				return fmt.Errorf("%s: source commit mismatch", tag)
			}
			tmp, err := os.MkdirTemp("", "geosite-registry-verify-")
			if err != nil {
				return err
			}
			defer os.RemoveAll(tmp)
			a, b := filepath.Join(tmp, "downloaded"), filepath.Join(tmp, "offline")
			if _, err = stageNumberedRelease(tag, a, "", current, download); err != nil {
				return err
			}
			if _, err = stageNumberedRelease(tag, b, a, current, download); err != nil {
				return err
			}
			for _, name := range numberedNames {
				first, e := os.ReadFile(filepath.Join(a, name))
				if e != nil {
					return e
				}
				second, e := os.ReadFile(filepath.Join(b, name))
				if e != nil {
					return e
				}
				if string(first) != string(second) {
					return fmt.Errorf("%s: offline stage mismatch: %s", tag, name)
				}
			}
			sha, err = remote(tag)
			if err != nil {
				return err
			}
			if sha != row.Commit {
				return fmt.Errorf("%s: tag moved during verification", tag)
			}
			return nil
		}(); err != nil {
			return err
		}
		fmt.Fprintf(out, "Recovery registry %s: source commit and all five assets verified; offline staging identical\n", tag)
	}
	fmt.Fprintf(out, "Recovery registry: %d new tags verified\n", len(tags))
	return nil
}

func numberedSelection(tag, sha, previous string) error {
	if !numberedTag.MatchString(tag) || !numberedTag.MatchString(previous) || tag == previous {
		return fmt.Errorf("select distinct numbered release and recovery baseline tags")
	}
	a, b := strings.Split(tag[1:], "."), strings.Split(previous[1:], ".")
	cmp := 0
	for i := 0; i < 3; i++ {
		x, y := new(big.Int), new(big.Int)
		if i < len(a) {
			x.SetString(a[i], 10)
		}
		if i < len(b) {
			y.SetString(b[i], 10)
		}
		if cmp = x.Cmp(y); cmp != 0 {
			break
		}
	}
	if cmp <= 0 {
		return fmt.Errorf("recovery baseline must precede candidate tag")
	}
	if !liveSHA.MatchString(sha) {
		return fmt.Errorf("invalid approved numbered DAT SHA-256")
	}
	return nil
}

func verifyNumberedReceipt(tag, sha, previous, bundle, expected, receipt, registry, lock string) error {
	if err := numberedSelection(tag, sha, previous); err != nil {
		return err
	}
	raw, err := os.ReadFile(receipt)
	if err != nil || !liveSHA.MatchString(expected) || fingerprintSHA(raw) != expected {
		return fmt.Errorf("numbered recovery receipt missing or digest mismatch")
	}
	var row struct {
		Schema         int                    `json:"schema"`
		Tag            string                 `json:"tag"`
		Candidate      map[string]numberedPin `json:"candidate_assets"`
		BaselineTag    string                 `json:"baseline_tag"`
		BaselineCommit string                 `json:"baseline_commit"`
		Baseline       map[string]numberedPin `json:"baseline_assets"`
		Lock           string                 `json:"inputs_lock_sha256"`
		Archive        string                 `json:"input_archive_sha256"`
	}
	if err = numberedStrictJSON(raw, &row); err != nil {
		return err
	}
	pins, err := numberedPins(bundle)
	if err != nil {
		return err
	}
	if row.Schema != 1 || row.Tag != tag || row.BaselineTag != previous || !reflect.DeepEqual(row.Candidate, pins) || pins[numberedDAT].SHA != sha {
		return fmt.Errorf("numbered recovery receipt does not match approved bundle")
	}
	baseline, err := readNumberedRelease(previous, registry)
	if err != nil {
		return err
	}
	lockRaw, err := os.ReadFile(lock)
	if err != nil {
		return err
	}
	if row.BaselineCommit != baseline.Commit || !reflect.DeepEqual(row.Baseline, baseline.Assets) || row.Lock != fingerprintSHA(lockRaw) || !liveSHA.MatchString(row.Archive) {
		return fmt.Errorf("numbered recovery receipt does not match reviewed inputs or rollback baseline")
	}
	return nil
}

func numberedRecoveryCommand(args []string) error {
	if len(args) > 0 {
		a := args[1:]
		switch args[0] {
		case "rehearse-current-cas":
			if len(a) == 3 {
				return rehearseCurrentCAS(".", a[0], a[1], a[2], os.Environ(), promotionRun, os.Stdout)
			}
		case "replay-current":
			if len(a) == 0 {
				return numberedReplayCurrent(".", os.Stdout)
			}
		case "replay-work":
			if len(a) == 3 {
				return numberedReplayWork(a[0], a[1], a[2])
			}
		case "check":
			if len(a) == 4 || (len(a) == 6 && a[4] == "--previous-files") {
				previousFiles := ""
				if len(a) == 6 {
					previousFiles = a[5]
				}
				return numberedCheckReplay(".", a[0], a[1], a[2], a[3], previousFiles, numberedArchiveReplay, liveCurlLimit, os.Stdout)
			}
		case "registry":
			if len(a) == 2 {
				return verifyNumberedRegistry(a[0], a[1], func(tag string) (string, error) {
					return numberedRemoteCommit(tag, func(args ...string) ([]byte, error) {
						ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
						defer cancel()
						return exec.CommandContext(ctx, "git", args...).Output()
					})
				}, liveCurlLimit, os.Stdout)
			}
		case "read":
			if len(a) == 2 {
				row, err := readNumberedRelease(a[0], a[1])
				if err != nil {
					return err
				}
				return json.NewEncoder(os.Stdout).Encode(row)
			}
		case "stage":
			if len(a) == 4 {
				row, err := stageNumberedRelease(a[0], a[1], a[2], a[3], liveCurlLimit)
				if err != nil {
					return err
				}
				return json.NewEncoder(os.Stdout).Encode(row)
			}
		case "pins":
			if len(a) == 1 {
				pins, err := numberedPins(a[0])
				if err != nil {
					return err
				}
				return json.NewEncoder(os.Stdout).Encode(pins)
			}
		case "selection":
			if len(a) == 3 {
				return numberedSelection(a[0], a[1], a[2])
			}
		case "verify-receipt":
			if len(a) == 5 {
				return verifyNumberedReceipt(a[0], a[1], a[2], a[3], a[4], filepath.Join(a[3], numberedReceipt), numberedRegistry, numberedLock)
			}
			if len(a) == 8 {
				return verifyNumberedReceipt(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7])
			}
		}
	}
	return fmt.Errorf("usage: geosite-delta numbered-recovery registry|read|stage|pins|selection|rehearse-current-cas|replay-current|replay-work|check|verify-receipt ...")
}
