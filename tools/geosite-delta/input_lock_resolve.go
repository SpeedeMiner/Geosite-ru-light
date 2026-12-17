package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
)

type reviewedResolveConfig struct {
	Lock, Snapshot, Store, ReportJSON string
	Release, RequireDurable           bool
}

// Resolve only exact reviewed inputs. An absent manifest is a miss; a present
// but invalid snapshot or durable object must never trigger upstream fallback.
func resolveReviewed(c reviewedResolveConfig) error {
	raw := []byte(c.Lock)
	if err := validateInputLock(bytes.NewReader(raw)); err != nil {
		return err
	}
	lock, err := storeJSON(raw)
	if err != nil {
		return err
	}
	treeRow := lock["domain_list_community"].(map[string]any)
	rows := map[string]map[string]any{}
	material := lockedMaterializeConfig{Report: "geosite_RU_inputs.json", ReportJSON: c.ReportJSON}
	for _, v := range lock["sources"].([]any) {
		row := v.(map[string]any)
		name := lockString(row, "name")
		rows[name] = row
		material.Sources = append(material.Sources, lockedPayload{Name: name, Output: lockString(row, "output"), URL: lockString(row, "url"), Repository: lockString(row, "repository"), Revision: lockString(row, "revision"), SHA256: lockString(row, "sha256"), Size: lockInt(row, "size")})
	}
	// Keep the original Python provenance bytes, but ensure they describe this lock.
	report, err := storeJSON([]byte(c.ReportJSON))
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(lock, report) {
		return fmt.Errorf("provenance does not match exact lock")
	}
	const tree = "domain-list-community"
	if _, err := os.Lstat(tree); err == nil {
		return fmt.Errorf("reviewed tree destination already exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	diag := func(source, method, reason string) error {
		row := rows[source]
		var digest any
		if source == "" {
			source = "v2fly"
			row = treeRow
			digest = row["archive_tree_sha256"]
		} else {
			digest = row["sha256"]
		}
		line, err := json.Marshal(map[string]any{"schema": 1, "mode": "locked", "source": source, "revision": row["revision"], "expected_digest": digest, "fetch_method": method, "failure_reason": reason})
		if err != nil {
			return err
		}
		fmt.Println("GEOSITE_INPUT_DIAGNOSTIC " + string(line))
		if path := os.Getenv("GEOSITE_INPUT_DIAGNOSTICS"); path != "" {
			return liveAppend(path, string(line)+"\n")
		}
		return nil
	}
	reject := func(err error, method string) error {
		var failure *snapshotFailure
		source, reason := "", "archive_invalid"
		if errors.As(err, &failure) {
			source, reason = failure.Source, failure.Reason
		}
		if e := diag(source, method, reason); e != nil {
			return e
		}
		return err
	}
	work, err := os.MkdirTemp(".", ".geosite-reviewed-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	durable := filepath.Join(work, "durable")
	hasBackend := c.Store != "" || c.Release
	restore := func() error {
		if c.Store != "" {
			return restoreReviewedStore(c.Store, durable, raw)
		}
		return restoreReviewedRelease(durable, raw, liveCurlLimit)
	}
	readback := func() (bool, error) {
		err := restore()
		if err == nil {
			return true, nil
		}
		var missing storeMissing
		if errors.As(err, &missing) {
			if e := diag("", "durable_storage", "snapshot_missing"); e != nil {
				return false, e
			}
			if c.RequireDurable {
				return false, err
			}
			return false, nil
		}
		return false, reject(err, "durable_storage")
	}
	install := func(snapshot, method string) error {
		staged := filepath.Join(work, "tree")
		if err := stageReviewedSnapshot(snapshot, staged, raw); err != nil {
			return reject(err, method)
		}
		material.Snapshot, material.Method = filepath.Join(snapshot, "inputs"), method
		if err := lockedMaterialize(material, liveCurlLimit, livePublicStatus); err != nil {
			return err
		}
		if err := os.Rename(staged, tree); err != nil {
			return err
		}
		return diag("", method, "verified")
	}
	ready := false
	if c.RequireDurable {
		if !hasBackend {
			if err := diag("", "durable_storage", "snapshot_missing"); err != nil {
				return err
			}
			return fmt.Errorf("new lock requires durable snapshot")
		}
		ready, err = readback()
		if err != nil {
			return err
		}
	}
	if c.Snapshot != "" {
		if _, err := os.Lstat(c.Snapshot); err == nil {
			return install(c.Snapshot, "local_snapshot")
		} else if !os.IsNotExist(err) {
			return reject(err, "local_snapshot")
		}
		if err := diag("", "local_snapshot", "snapshot_missing"); err != nil {
			return err
		}
	}
	if hasBackend {
		if !c.RequireDurable {
			ready, err = readback()
			if err != nil {
				return err
			}
		}
		if ready {
			return install(durable, "durable_storage")
		}
	} else if err := diag("", "durable_storage", "snapshot_missing"); err != nil {
		return err
	}
	if c.RequireDurable {
		return fmt.Errorf("new lock requires durable snapshot")
	}
	staged := filepath.Join(work, "upstream-tree")
	err = checkoutReviewedTree(staged, lockString(treeRow, "revision"), runReviewedGit, livePublicStatus)
	if err == nil {
		digest, e := fingerprintDataTree(staged)
		if e != nil {
			err = snapshotError("", "archive_invalid", "invalid v2fly archive tree")
		} else if digest != lockString(treeRow, "archive_tree_sha256") {
			err = snapshotError("", "checksum_mismatch", "v2fly data archive fingerprint mismatch")
		}
	}
	if err != nil {
		reason := liveFailureReason(err, lockString(treeRow, "repository"), livePublicStatus)
		var failure *snapshotFailure
		if errors.As(err, &failure) {
			reason = failure.Reason
		}
		if e := diag("", "pinned_upstream", reason); e != nil {
			return e
		}
		return err
	}
	if err := diag("", "pinned_upstream", "verified"); err != nil {
		return err
	}
	if err := lockedMaterialize(material, liveCurlLimit, livePublicStatus); err != nil {
		return err
	}
	return os.Rename(staged, tree)
}

func reviewedResolveCommand(args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree resolve < config.json")
	}
	var c reviewedResolveConfig
	if err := json.NewDecoder(os.Stdin).Decode(&c); err != nil {
		return err
	}
	err := resolveReviewed(c)
	var missing storeMissing
	var failure *snapshotFailure
	if errors.As(err, &missing) {
		failure = &snapshotFailure{"", "snapshot_missing", missing.Error()}
	}
	if failure != nil || errors.As(err, &failure) {
		raw, e := json.Marshal(failure)
		if e != nil {
			return e
		}
		fmt.Println("GEOSITE_REVIEWED_FAILURE " + string(raw))
	}
	return err
}

// Read the exact lock once; only the provenance report is reindented.
// The original bytes remain the CAS key and snapshot verification input.
func configuredReviewedResolve(raw []byte, lookup func(string) (string, bool), requireDurable bool) (reviewedResolveConfig, error) {
	if err := validateInputLock(bytes.NewReader(raw)); err != nil {
		return reviewedResolveConfig{}, err
	}
	lock, err := storeJSON(raw)
	if err != nil {
		return reviewedResolveConfig{}, err
	}
	sources, err := configuredSources(lookup)
	if err != nil {
		return reviewedResolveConfig{}, err
	}
	rows := map[string]string{}
	for _, value := range lock["sources"].([]any) {
		row := value.(map[string]any)
		rows[lockString(row, "name")] = lockString(row, "output")
	}
	if len(sources) != len(rows) {
		return reviewedResolveConfig{}, fmt.Errorf("lock does not match configured build inputs")
	}
	for _, source := range sources {
		if rows[source.Name] != liveOutputPath(source.Output) {
			return reviewedResolveConfig{}, fmt.Errorf("lock does not match configured build inputs")
		}
	}
	var report bytes.Buffer
	if err := json.Indent(&report, bytes.TrimSpace(raw), "", "  "); err != nil {
		return reviewedResolveConfig{}, err
	}
	report.WriteByte('\n')
	snapshot, _ := lookup("GEOSITE_LOCKED_SNAPSHOT_DIR")
	store, _ := lookup("GEOSITE_DURABLE_INPUT_DIR")
	release, _ := lookup("GEOSITE_RELEASE_CAS")
	return reviewedResolveConfig{Lock: string(raw), Snapshot: snapshot, Store: store,
		ReportJSON: report.String(), Release: release == "true", RequireDurable: requireDurable}, nil
}

func configuredReviewedCommand(mode string, args []string) error {
	if len(args) > 1 || (len(args) == 1 && (mode != "prepare-configured" || args[0] != "--require-durable")) {
		return fmt.Errorf("usage: geosite-delta reviewed-tree ref|prepare-configured [--require-durable]")
	}
	raw, err := os.ReadFile("data/geosite-inputs.lock.json")
	if err != nil {
		return err
	}
	if mode == "ref" {
		if err := validateInputLock(bytes.NewReader(raw)); err != nil {
			return err
		}
		lock, err := storeJSON(raw)
		if err != nil {
			return err
		}
		fmt.Println(lockString(lock["domain_list_community"].(map[string]any), "revision"))
		return nil
	}
	config, err := configuredReviewedResolve(raw, os.LookupEnv, len(args) == 1)
	if err != nil {
		return err
	}
	return resolveReviewed(config)
}
