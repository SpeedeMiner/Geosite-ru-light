package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"
)

// Only the digest-only report is exported. A disposable CAS is not proof of
// durable operational persistence or authority to apply anything.
func casRuntimePins(root string) (map[string]string, error) {
	names, err := releaseBundleNames(root)
	if err != nil {
		return nil, err
	}
	pins := map[string]string{}
	for _, name := range names {
		if name != numberedDAT && !strings.HasSuffix(name, ".srs") && !strings.HasSuffix(name, ".mrs") {
			continue
		}
		sha, err := liveHash(filepath.Join(root, name))
		if err != nil {
			return nil, err
		}
		pins[name] = sha
	}
	if len(pins) != 37 {
		return nil, fmt.Errorf("expected all 37 runtime binaries")
	}
	return pins, nil
}

func casDiagnosticReceipts(raw []byte, reader io.Reader) ([]map[string]any, error) {
	if err := validateInputLock(bytes.NewReader(raw)); err != nil {
		return nil, err
	}
	lock, err := storeJSON(raw)
	if err != nil {
		return nil, err
	}
	wanted := map[string][2]string{}
	for _, v := range lock["sources"].([]any) {
		row := v.(map[string]any)
		wanted[lockString(row, "name")] = [2]string{lockString(row, "revision"), lockString(row, "sha256")}
	}
	tree := lock["domain_list_community"].(map[string]any)
	wanted["v2fly"] = [2]string{lockString(tree, "revision"), lockString(tree, "archive_tree_sha256")}
	scanner := bufio.NewScanner(reader)
	seen := []map[string]any{}
	for scanner.Scan() {
		row, err := storeJSON(scanner.Bytes())
		if err != nil {
			return nil, err
		}
		name := lockString(row, "source")
		pin, ok := wanted[name]
		if !ok || row["mode"] != "locked" || row["fetch_method"] != "durable_storage" || row["failure_reason"] != "verified" || pin != [2]string{lockString(row, "revision"), lockString(row, "expected_digest")} {
			return nil, fmt.Errorf("rehearsal did not use exact CAS inputs exclusively")
		}
		delete(wanted, name)
		seen = append(seen, row)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(wanted) != 0 {
		return nil, fmt.Errorf("rehearsal did not use exact CAS inputs exclusively")
	}
	return seen, nil
}

func casRehearsalEnv(env []string, store, diagnostics string) []string {
	clean := []string{}
	for _, value := range env {
		key, _, _ := strings.Cut(value, "=")
		switch key {
		case "GH_TOKEN", "GITHUB_TOKEN", "GEOSITE_LOCKED_SNAPSHOT_DIR":
			continue
		}
		clean = append(clean, value)
	}
	return promotionEnv(clean, "GEOSITE_DURABLE_INPUT_DIR="+store, "GEOSITE_INPUT_DIAGNOSTICS="+diagnostics, "GOWORK=off", "GOTOOLCHAIN=local")
}

func rehearseCurrentCAS(root, rolling, floor, report string, env []string, run promotionRunner, out io.Writer) (err error) {
	root, err = filepath.Abs(root)
	if err != nil {
		return err
	}
	rolling, err = filepath.Abs(rolling)
	if err != nil {
		return err
	}
	floor, err = filepath.Abs(floor)
	if err != nil {
		return err
	}
	report, err = filepath.Abs(report)
	if err != nil {
		return err
	}
	if _, e := os.Lstat(report); !os.IsNotExist(e) {
		return fmt.Errorf("rehearsal report already exists or inaccessible")
	}
	raw, err := os.ReadFile(filepath.Join(root, numberedLock))
	if err != nil {
		return err
	}
	if err = validateInputLock(bytes.NewReader(raw)); err != nil {
		return err
	}
	expected, err := casRuntimePins(root)
	if err != nil {
		return err
	}
	rollingSHA, err := liveHash(rolling)
	if err != nil {
		return err
	}
	if rollingSHA != expected[numberedDAT] {
		return fmt.Errorf("no-op promotion rehearsal requires identical reviewed and rolling DAT")
	}
	evidence := map[string]any{"schema": 1, "authorization": false, "mode": "read_only_noop_promotion_rehearsal", "persistence_verified": false, "lock_sha256": fingerprintSHA(raw), "source_sha": nil, "status": "failed"}
	for _, v := range env {
		if k, val, _ := strings.Cut(v, "="); k == "GITHUB_SHA" {
			evidence["source_sha"] = val
		}
	}
	// Reserve only a new output path; report failure as well as success.
	file, err := os.OpenFile(report, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			evidence["status"] = "failed"
		}
		encoder := json.NewEncoder(file)
		encoder.SetIndent("", "  ")
		err = errors.Join(err, encoder.Encode(evidence), file.Close())
		if err == nil {
			fmt.Fprintln(out, "CAS_REHEARSAL all reviewed inputs restored from disposable CAS; full no-op promotion validation and 37/37 binary equality passed; authorization=false")
		}
	}()
	tmp, err := os.MkdirTemp("", "geosite-cas-rehearsal-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	archive, store, work := filepath.Join(tmp, "inputs.zip"), filepath.Join(tmp, "store"), filepath.Join(tmp, "work")
	if err = createReviewedArchive(root, filepath.Join(root, "domain-list-community"), filepath.Join(root, numberedLock), archive, raw); err != nil {
		return err
	}
	if err = ingestReviewedArchive(archive, store, raw); err != nil {
		return err
	}
	if err = os.Remove(archive); err != nil {
		return err
	}
	size, err := reviewedStoreSize(store)
	if err != nil {
		return err
	}
	evidence["store_bytes"] = size
	evidence["manifest_sha256"], err = liveHash(filepath.Join(store, "manifests", fingerprintSHA(raw)+".json"))
	if err != nil {
		return err
	}
	receipt, diagnostics := filepath.Join(tmp, "noop.json"), filepath.Join(tmp, "diagnostics.jsonl")
	if err = os.WriteFile(receipt, []byte("{\"schema_version\":1,\"blocked_by_cap\":false,\"promotions\":[],\"exclusions\":[]}\n"), 0600); err != nil {
		return err
	}
	clean := casRehearsalEnv(env, store, diagnostics)
	// Preserve the established isolated checkout on the CI runner; never copy
	// generated files, State or local secrets into the validation checkout.
	if err = run(context.Background(), root, clean, 60*time.Second, os.Stderr, "git", "worktree", "add", "--detach", work, "HEAD"); err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, run(context.Background(), root, clean, 60*time.Second, os.Stderr, "git", "worktree", "remove", "--force", work))
	}()
	if err = run(context.Background(), work, promotionBuildEnv(work, clean), 300*time.Second, os.Stderr, "go", "build", "-o", ".promotion-delta", "./tools/geosite-delta"); err != nil {
		return err
	}
	dat, err := promotionValidate(work, rolling, floor, receipt, true, clean, run)
	if err != nil {
		return err
	}
	bundle, err := releaseStageSeal(work, tmp, dat)
	if err != nil {
		return err
	}
	f, err := os.Open(diagnostics)
	if err != nil {
		return err
	}
	seen, err := casDiagnosticReceipts(raw, f)
	closeErr := f.Close()
	if err = errors.Join(err, closeErr); err != nil {
		return err
	}
	actual, err := casRuntimePins(filepath.Join(tmp, "validated-bundle"))
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(actual, expected) {
		return fmt.Errorf("CAS replay runtime binary mismatch")
	}
	evidence["status"] = "passed"
	evidence["verified_sources"] = len(seen)
	evidence["upstream_input_fetches"] = 0
	evidence["validated_bundle_sha256"] = bundle
	evidence["dat_sha256"] = dat
	evidence["binaries"] = actual
	evidence["diagnostic_receipts"] = seen
	return nil
}
