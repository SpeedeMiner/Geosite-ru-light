package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
)

var attributionDATs = []string{"runetfreedom", "hydra", "grimbird", "mvrvntn", "yularzhi", "kirill", "digne"}
var attributionTexts = []string{"davoyan", "w1zardz", "kyoresuas"}

type attributionBatchConfig struct {
	Filter, Delta, Baseline, Mode, Manifest, Hydra, Local, Block, V2fly, Approved string
	Inputs                                                                        map[string]string
	Workers                                                                       int
	CompareSequential, Reuse                                                      bool
}

type attributionBuildKey struct {
	Paths            []string
	Selected, Merged []byte
}

type attributionMeasurement struct {
	Row map[string]any
	SHA string
	Hit bool
	Err error
}

func attributionBatch(c attributionBatchConfig) (map[string]any, error) {
	if c.Workers < 1 || c.Workers > 4 {
		return nil, fmt.Errorf("attribution workers must be in 1..4")
	}
	if c.Mode != "locked" && c.Mode != "live" {
		return nil, fmt.Errorf("invalid attribution mode")
	}
	names := append(append(append([]string{}, attributionDATs...), attributionTexts...), "v2fly", "local")
	if len(c.Inputs) != len(names)-3 {
		return nil, fmt.Errorf("unrecognized production source inventory")
	}
	for _, name := range names[:len(names)-2] {
		if name != "digne" && c.Inputs[name] == "" {
			return nil, fmt.Errorf("unrecognized production source inventory")
		}
	}
	baselineBytes, err := os.ReadFile(c.Baseline)
	if err != nil {
		return nil, err
	}
	baselineRules, err := decode(c.Baseline)
	if err != nil {
		return nil, err
	}
	initial, err := attributionRow(c.Baseline, c.Baseline)
	if err != nil {
		return nil, err
	}
	total := initial["ru_rules"].(int)
	if total == 0 {
		return nil, fmt.Errorf("empty attribution baseline RU")
	}
	tmp, err := os.MkdirTemp("", "geosite-attribution-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	if err := attributionPlaceholders(tmp); err != nil {
		return nil, err
	}
	researchOnly := filepath.Join(tmp, "research-only-placeholder.dat")
	noDAT := filepath.Join(tmp, "empty-category-ru.dat")
	noText := filepath.Join(tmp, "empty-positive.txt")
	shared := []string{c.Filter, c.Delta, c.Baseline, c.Manifest, c.Hydra, c.Local, c.Block, c.V2fly, c.Approved, researchOnly, noDAT, noText}
	for _, path := range c.Inputs {
		shared = append(shared, path)
	}
	// The adapter resolves explicit paths; reject ambiguous direct CLI inputs.
	for _, path := range shared {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return nil, fmt.Errorf("attribution input path must be absolute and clean: %q", path)
		}
	}
	before, err := attributionInputs("local/categories", shared)
	if err != nil {
		return nil, err
	}
	var controlKey attributionBuildKey
	var controlBytes []byte
	build := func(omit, dir string, reuse bool) (string, attributionBuildKey, bool, error) {
		var key attributionBuildKey
		if err := os.Mkdir(dir, 0700); err != nil {
			return "", key, false, err
		}
		if err := attributionStage(dir, omit, c.Manifest, c.Local, c.V2fly); err != nil {
			return "", key, false, err
		}
		selected, merged := filepath.Join(dir, "manifest.txt"), filepath.Join(dir, "local.txt")
		var readErr error
		key.Selected, readErr = os.ReadFile(selected)
		if readErr != nil {
			return "", key, false, readErr
		}
		key.Merged, readErr = os.ReadFile(merged)
		if readErr != nil {
			return "", key, false, readErr
		}
		for _, name := range attributionDATs {
			path := c.Inputs[name]
			if name == "digne" {
				path = researchOnly
			} else if name == "runetfreedom" && omit == name {
				path = noDAT
			}
			key.Paths = append(key.Paths, path)
		}
		for _, name := range attributionTexts {
			path := c.Inputs[name]
			if omit == name {
				path = noText
			}
			key.Paths = append(key.Paths, path)
		}
		output := filepath.Join(dir, "candidate.dat")
		// The other arguments and environment are fixed by c; shared input
		// identities are checked again before any report is returned.
		if reuse && reflect.DeepEqual(key, controlKey) {
			return output, key, true, os.WriteFile(output, controlBytes, 0600)
		}
		args := append([]string{"build"}, key.Paths[:len(attributionDATs)]...)
		texts := key.Paths[len(attributionDATs):]
		args = append(args, texts[0], selected, c.Hydra, merged, c.Block, texts[1], texts[2], filepath.Join(dir, "new-sources.txt"), output)
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, c.Filter, args...)
		cmd.Env = append(os.Environ(), "MIN_RU_RULES=1", "RU_APPROVED_MANIFEST="+c.Approved, "RU_SUPPRESSED_ROOTS_REPORT="+filepath.Join(dir, "suppressed.tsv"))
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			detail := stderr.String()
			if len(detail) > 1600 {
				detail = detail[len(detail)-1600:]
			}
			return "", key, false, fmt.Errorf("ablation %s: %w: %s", omit, err, detail)
		}
		return output, key, false, nil
	}
	control, key, _, err := build("", filepath.Join(tmp, "control"), false)
	if err != nil {
		return nil, err
	}
	controlKey = key
	controlBytes, err = os.ReadFile(control)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(controlBytes, baselineBytes) {
		return nil, fmt.Errorf("attribution control does not reproduce baseline bytes")
	}
	measure := func(name, dir string, reuse bool) attributionMeasurement {
		output, _, hit, err := build(name, dir, reuse)
		if err != nil {
			return attributionMeasurement{Err: err}
		}
		row, err := attributionRow(c.Baseline, output)
		if err != nil {
			return attributionMeasurement{Err: err}
		}
		if row["ru_rules"] != total {
			return attributionMeasurement{Err: fmt.Errorf("attribution baseline rule count changed")}
		}
		delete(row, "ru_rules")
		sha := row["sha256"].(string)
		delete(row, "sha256")
		candidateRules, err := decode(output)
		if err != nil {
			return attributionMeasurement{Err: fmt.Errorf("independent coverage decode failed for %s: %w", name, err)}
		}
		addedRU, lostRU, changedNonRU, err := writeSemanticDeltaTo(filepath.Join(dir, "semantic.md"), baselineRules, candidateRules, io.Discard)
		if err != nil {
			return attributionMeasurement{Err: fmt.Errorf("independent coverage semantic delta failed for %s: %w", name, err)}
		}
		if len(addedRU) != row["ru_added"].(int) || len(lostRU) != row["ru_lost"].(int) {
			return attributionMeasurement{Err: fmt.Errorf("independent coverage disagreement: %s", name)}
		}
		gateErr := verifyCategoryTransition(baselineRules, candidateRules, addedRU, lostRU, changedNonRU)
		if row["protected_identical"] == true && row["ru_lost"] == 0 && row["ru_added"] == 0 && gateErr != nil {
			return attributionMeasurement{Err: fmt.Errorf("unexpected independent gate failure: %s", name)}
		}
		row["source"] = name
		return attributionMeasurement{Row: row, SHA: sha, Hit: hit}
	}
	batch := func(workers int, label string, reuse bool) ([]attributionMeasurement, time.Duration, error) {
		dir := filepath.Join(tmp, label)
		if err := os.Mkdir(dir, 0700); err != nil {
			return nil, 0, err
		}
		start := time.Now()
		results := make([]attributionMeasurement, len(names))
		jobs := make(chan int)
		var wg sync.WaitGroup
		for range workers {
			wg.Go(func() {
				for i := range jobs {
					results[i] = measure(names[i], filepath.Join(dir, names[i]), reuse)
				}
			})
		}
		for i := range names {
			jobs <- i
		}
		close(jobs)
		wg.Wait()
		elapsed := time.Since(start)
		hits := []string{}
		for i, r := range results {
			if r.Err != nil {
				return nil, 0, r.Err
			}
			if r.Hit {
				hits = append(hits, names[i])
			}
		}
		fmt.Printf("ATTRIBUTION_TIMING %s %s workers=%d ablations=%d seconds=%.3f\n", c.Mode, label, workers, len(results), elapsed.Seconds())
		fmt.Printf("ATTRIBUTION_REUSE %s %s hits=%d sources=%s\n", c.Mode, label, len(hits), strings.Join(hits, ","))
		return results, elapsed, nil
	}
	results, elapsed, err := batch(c.Workers, "primary", c.Reuse)
	if err != nil {
		return nil, err
	}
	if c.CompareSequential {
		serial, serialTime, err := batch(1, "reference", false)
		if err != nil {
			return nil, err
		}
		for i, r := range results {
			if r.SHA != serial[i].SHA || !reflect.DeepEqual(r.Row, serial[i].Row) {
				return nil, fmt.Errorf("parallel attribution differs from sequential reference")
			}
		}
		fmt.Printf("ATTRIBUTION_EQUIVALENT %s %d/%d report rows and DAT digests; speedup=%.3f\n", c.Mode, len(results), len(names), serialTime.Seconds()/max(elapsed.Seconds(), 1e-9))
	}
	after, err := attributionInputs("local/categories", shared)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(before, after) {
		return nil, fmt.Errorf("shared attribution inputs changed during evaluation")
	}
	rows := make([]map[string]any, 0, len(results))
	for _, r := range results {
		row := r.Row
		fmt.Printf("ATTRIBUTION %s %s lost=%d added=%d typed_identical=%t protected=%t\n", c.Mode, row["source"], row["ru_lost"], row["ru_added"], row["typed_identical"], row["protected_identical"])
		rows = append(rows, row)
	}
	inputs := map[string]string{}
	for name, path := range c.Inputs {
		inputs[name] = before[path].SHA
	}
	return map[string]any{"schema": 1, "mode": c.Mode, "baseline_sha256": before[c.Baseline].SHA, "ru_rules": total, "inputs": inputs, "manifest_sha256": before[c.Manifest].SHA, "local_sha256": before[c.Local].SHA, "rows": rows}, nil
}

func attributionBatchCommand(output string) error {
	var config attributionBatchConfig
	if err := json.NewDecoder(os.Stdin).Decode(&config); err != nil {
		return err
	}
	return writeAttributionBatch(config, output)
}

func writeAttributionBatch(config attributionBatchConfig, output string) error {
	result, err := attributionBatch(config)
	if err != nil {
		return err
	}
	revision, err := attributionRevision(config.Mode, "domain-list-community", "data/geosite-inputs.lock.json")
	if err != nil {
		return err
	}
	data, err := attributionReport(result, revision)
	if err != nil {
		return err
	}
	return os.WriteFile(output, data, 0600)
}

// Preserve the legacy archived-tree check and report the actual checkout HEAD
// for live or checked-out inputs. Do not substitute a lock revision for HEAD.
func attributionRevision(mode, tree, lockPath string) (string, error) {
	_, err := os.Stat(filepath.Join(tree, ".git"))
	if mode == "locked" && os.IsNotExist(err) {
		raw, err := os.ReadFile(lockPath)
		if err != nil {
			return "", err
		}
		if err := validateInputLock(bytes.NewReader(raw)); err != nil {
			return "", err
		}
		lock, err := storeJSON(raw)
		if err != nil {
			return "", err
		}
		pin := lock["domain_list_community"].(map[string]any)
		digest, err := fingerprintDataTree(tree)
		if err != nil {
			return "", fmt.Errorf("invalid v2fly archive tree: %w", err)
		}
		if digest != lockString(pin, "archive_tree_sha256") {
			return "", fmt.Errorf("v2fly data archive fingerprint mismatch")
		}
		return lockString(pin, "revision"), nil
	}
	head, err := attributionGit("-C", tree, "rev-parse", "HEAD")
	return strings.TrimSpace(head), err
}

// Python round(..., 4) rounds the binary64 quotient to four decimal places.
// Keep the same decimal representation, including .0 for whole percentages.
func attributionPercent(lost, total int) json.Number {
	value := float64(100*lost) / float64(total)
	decimal := strings.TrimRight(strconv.FormatFloat(value, 'f', 4, 64), "0")
	if strings.HasSuffix(decimal, ".") {
		decimal += "0"
	}
	return json.Number(decimal)
}

func attributionReport(result map[string]any, revision string) ([]byte, error) {
	result["v2fly_revision"] = revision
	total := result["ru_rules"].(int)
	for _, row := range result["rows"].([]map[string]any) {
		row["unique_loss_pct"] = attributionPercent(row["ru_lost"].(int), total)
	}
	compact, err := fingerprintJSON(result)
	if err != nil {
		return nil, err
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, compact, "", "  "); err != nil {
		return nil, err
	}
	pretty.WriteByte('\n')
	return pretty.Bytes(), nil
}
