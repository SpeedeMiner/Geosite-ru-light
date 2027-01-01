package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

var parkingFaultCDNRe = regexp.MustCompile(`^(?:geosite_RU\.dat|geosite_[A-Z0-9]+(?:-[A-Z0-9]+)*\.(?:srs|mrs))$`)

func parkingFaultDigest(t *testing.T, v any) string {
	t.Helper()
	b, err := stateCodecCanonical(v)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func parkingFaultClone(m map[string]any) map[string]any {
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	out, err := journalParseJSON(b)
	if err != nil {
		panic(err)
	}
	return out
}

func TestParkingJournalFaultRetireAndRestoreWithAtomicFailureAndDeliveryRetry(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	_, metadata, _, _ := f.recoveryFixture()
	f.mustGit("reset", "--hard", f.record["base_main"].(string))

	const host = "old.example.net"
	for _, p := range []string{"local/ru.txt", "data/v11-approved-effective-ru.txt"} {
		f.writeFile(filepath.Join(f.work, p), []byte("full:"+host+"\nfull:api."+host+"\n"))
	}
	f.writeFile(filepath.Join(f.work, "data/retired-domains.json"), []byte("{\"schema_version\":1,\"domains\":{}}\n"))
	f.writeFile(filepath.Join(f.work, "data/auto-direct-traffic-candidates.tsv"), []byte(host+"\tdocumented current DIRECT traffic policy\n"))
	parkingRegRaw, err := os.ReadFile(filepath.Join("..", "..", journalParkingReg))
	if err != nil {
		t.Fatal(err)
	}
	parkingReg, err := readParkingRegistry(filepath.Join("..", "..", journalParkingReg))
	if err != nil {
		t.Fatal(err)
	}
	f.writeFile(filepath.Join(f.work, journalParkingReg), parkingRegRaw)
	f.mustGit("add", ".")
	f.mustGit("commit", "-m", "parking source")
	base := f.mustGit("rev-parse", "HEAD")
	f.mustGit("push", "origin", base+":"+journalMainRef)

	mkParkingReceipt := func(day, runID, srcSHA string) map[string]any {
		mkASN := func(exitIP string) map[string]any {
			return map[string]any{
				"dns": true, "exit_ip": exitIP, "ip": "1.1.1.1", "tls": true, "verdict": "PARKED",
				"sha256": strings.Repeat("b", 64),
				"parking": map[string]any{
					"categories":      []any{"dns_ns", "html_content"},
					"fingerprints":    []any{"expired_ru", "registrar_parking_dns"},
					"registry_sha256": parkingReg.digest,
					"strong_page":     true,
				},
			}
		}
		return map[string]any{
			"asns":       map[string]any{"123": mkASN("8.8.8.8"), "456": mkASN("9.9.9.9")},
			"checked_at": day + "T01:00:00+00:00",
			"cycle_key":  day,
			"run_id":     runID,
			"source_sha": srcSHA,
			"verdict":    "PARKED",
		}
	}

	parkingReceipts := []any{
		mkParkingReceipt("2026-12-01", "1", strings.Repeat("a", 40)),
		mkParkingReceipt("2026-12-10", "2", strings.Repeat("a", 40)),
		mkParkingReceipt("2026-12-19", "3", base),
	}
	parkingScope := map[string]any{
		"cycle_key": "2026-12-19",
		"run_id":    "3",
		"registration": map[string]any{
			"registrable_domain": "example.net",
			"status":             "registered",
			"dns": map[string]any{
				"status":  "delegated",
				"answers": []any{map[string]any{"ip": "1.1.1.1", "ns": "ns.test.net", "ns_referral": true, "rcode": "NOERROR"}},
			},
			"rdap": map[string]any{"http": 200, "status": "registered", "url": "https://rdap.example.net/domain/example.net"},
		},
	}
	row := map[string]any{
		"consecutive_failure_cycles": 0,
		"consecutive_parking_cycles": 3,
		"consecutive_success_cycles": 0,
		"cycle_key":                  "2026-12-19",
		"domain":                     host,
		"last_asns":                  []any{"123", "456"},
		"last_checked_at":            "2026-12-19T01:00:00+00:00",
		"last_run_id":                "3",
		"last_status":                "PARKED",
		"parking_first_seen_at":      "2026-12-01T01:00:00+00:00",
		"parking_last_seen_at":       "2026-12-19T01:00:00+00:00",
		"parking_receipts":           parkingReceipts,
		"parking_scope":              parkingScope,
		"parking_shadow_only":        true,
		"published_rule":             true,
		"quarantine_status":          "ready_for_parked_exclusion",
		"rule_type":                  "full:",
		"source":                     "unknown_rotation",
	}
	source := map[string]any{"schema_version": 2, "domains": map[string]any{host: row}}
	tip := f.stateCommit(f.record["base_state"].(string), source)
	f.mustGit("push", "origin", tip+":"+journalStateRef)

	evDigest := parkingFaultDigest(t, map[string]any{"cycles": parkingReceipts, "scope": parkingScope})
	opBase := map[string]any{
		"host":            host,
		"rule":            "full:" + host,
		"excluded_on":     "2026-12-19",
		"evidence_sha256": evDigest,
	}
	opID := parkingFaultDigest(t, opBase)
	regEntry := map[string]any{
		"evidence_sha256":  evDigest,
		"excluded_on":      "2026-12-19",
		"history":          []any{},
		"next_review_on":   "2027-01-02",
		"operation_id":     opID,
		"original_sources": []any{"data/v11-approved-effective-ru.txt", "local/ru.txt"},
		"reason":           "confirmed_parked",
		"rule":             "full:" + host,
		"status":           "retired",
	}
	retireOp := map[string]any{
		"kind":             "parking_retirement",
		"host":             host,
		"rule":             "full:" + host,
		"state_row_sha256": parkingFaultDigest(t, row),
		"cycles":           parkingReceipts,
		"scope":            parkingScope,
		"registry_entry":   regEntry,
	}

	buildTarget := func(src map[string]any, srcTip, baseMain, cycle string, adds, removes []any, meta map[string]any) map[string]any {
		receipt := map[string]any{
			"schema_version":          1,
			"base_main":               baseMain,
			"state_tip":               srcTip,
			"dry_run":                 false,
			"validation":              "full_build_and_semantic_gate_passed",
			"validated_dat_sha256":    f.record["dat_sha256"],
			"validated_bundle_sha256": f.record["bundle_sha256"],
			"rolling_sha256":          f.record["rolling_sha256"],
			"cycle_key":               cycle,
			"state_sha256":            parkingFaultDigest(t, src),
			"blocked_by_cap":          false,
			"previous_cycle_usage":    map[string]any{"promotions": 0, "exclusions": 0},
			"promotions":              adds,
			"exclusions":              removes,
		}
		files := map[string]any{}
		for _, rel := range []string{"local/ru.txt", "data/v11-approved-effective-ru.txt", "data/retired-domains.json"} {
			raw, err := os.ReadFile(filepath.Join(f.work, rel))
			if err != nil {
				t.Fatal(err)
			}
			files[rel] = string(raw)
		}
		reg, err := journalParseJSON([]byte(files["data/retired-domains.json"].(string)))
		if err != nil {
			t.Fatal(err)
		}
		mutated, err := journalReceiptMutation(map[string]any{"receipt": receipt, "files": files, "registry": reg})
		if err != nil {
			t.Fatalf("journalReceiptMutation: %v", err)
		}
		for rel, content := range mutated.(map[string]string) {
			f.writeFile(filepath.Join(f.work, rel), []byte(content))
		}
		recRel := filepath.Join(journalReceiptDir, srcTip+".json")
		recBytes, err := stateCodecCanonical(receipt)
		if err != nil {
			t.Fatal(err)
		}
		f.writeFile(filepath.Join(f.work, recRel), recBytes)
		f.mustGit("add", recRel, "local/ru.txt", "data/v11-approved-effective-ru.txt", "data/retired-domains.json")
		f.mustGit("commit", "-m", "typed parking operation")
		mainCommit := f.mustGit("rev-parse", "HEAD")

		stamps := map[string]any{host: cycle + "T02:00:00+00:00"}
		nextStateAny, err := journalReceiptTransition(map[string]any{
			"state":   src,
			"receipt": receipt,
			"commit":  mainCommit,
			"stamps":  stamps,
		})
		if err != nil {
			t.Fatalf("journalReceiptTransition: %v", err)
		}
		targetState := nextStateAny.(map[string]any)
		targetTip := f.stateCommit(srcTip, targetState)

		f.orch.ghAPI = func(string) (map[string]any, error) { return parkingFaultClone(meta), nil }
		baseline, err := f.orch.captureBaseline(receipt["rolling_sha256"].(string), "fixture/repo")
		if err != nil {
			t.Fatalf("captureBaseline: %v", err)
		}
		f.record["schema_version"] = 2
		f.record["base_main"] = baseMain
		f.record["base_state"] = srcTip
		f.record["target_main"] = mainCommit
		f.record["target_state"] = targetTip
		f.record["cycle"] = cycle
		f.record["release_baseline"] = baseline
		f.record["receipt_sha256"] = journalSHA256(recBytes)
		f.env["GITHUB_SHA"] = baseMain
		f.env["GITHUB_REPOSITORY"] = "fixture/repo"
		f.record = parkingFaultClone(f.record)
		return targetState
	}

	var deliveredMeta map[string]any
	finishDelivery := func(tx, commit string, oldMeta map[string]any) {
		mainCommit := f.record["target_main"].(string)
		f.mustGit("checkout", "--detach", mainCommit)
		f.mustGit("switch", "--orphan", "delivery-"+tx[:12])
		entries, err := os.ReadDir(f.bundle)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if parkingFaultCDNRe.MatchString(e.Name()) {
				b, err := os.ReadFile(filepath.Join(f.bundle, e.Name()))
				if err != nil {
					t.Fatal(err)
				}
				f.writeFile(filepath.Join(f.work, e.Name()), b)
			}
		}
		f.mustGit("add", ".")
		f.mustGit("commit", "-m", "fixture delivery")
		raw := f.mustGit("rev-parse", "HEAD")
		f.mustGit("push", "--force", "origin", raw+":"+journalReleaseRef)
		f.mustGit("push", "--force", "origin", mainCommit+":"+journalRollingRef)
		f.mustGit("checkout", "--detach", mainCommit)

		assets := []any{}
		for _, e := range entries {
			if e.Name() == journalSealName {
				continue
			}
			b, err := os.ReadFile(filepath.Join(f.bundle, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			assets = append(assets, map[string]any{"name": e.Name(), "digest": "sha256:" + journalSHA256(b)})
		}
		deliveredMeta = map[string]any{
			"id":         oldMeta["id"],
			"tag_name":   "latest-optimized",
			"draft":      false,
			"prerelease": false,
			"body":       "- Source commit: [`" + mainCommit + "`]\n- DAT SHA-256: `" + f.record["dat_sha256"].(string) + "`",
			"assets":     assets,
		}
		snap := map[string]any{"release_id": deliveredMeta["id"], "release_commit": raw, "tag_commit": mainCommit}
		env := f.scheduledEnv(mainCommit)
		env["RECOVERY_TRANSACTION_ID"] = tx
		f.orch.env = cloneEnvMap(env)
		f.orch.deliverySnapshotFn = func(map[string]any, string, string) (map[string]any, error) {
			return parkingFaultClone(snap), nil
		}

		// 79/80 downloads must retain ACTIVE lock.
		f.orch.verifyDist = func(string, string, string, string, bool, map[string]string) (map[string]int, error) {
			return map[string]int{"release": 43, "cdn": 36}, nil
		}
		if _, err := f.orch.completeActive(tx, f.bundle); err == nil || !strings.Contains(err.Error(), "incomplete delivery") {
			t.Fatalf("expected incomplete delivery error, got %v", err)
		}
		if sha, _, _ := f.orch.remoteSHA(journalActiveRef); sha != commit {
			t.Fatalf("ACTIVE ref changed on incomplete delivery: %s != %s", sha, commit)
		}
		if sha, ok, _ := f.orch.remoteSHA(journalCompletedPrefix + tx); ok || sha != "" {
			t.Fatalf("unexpected completed ref: %s", sha)
		}

		// 80/80 downloads completes and releases lock.
		f.orch.verifyDist = func(string, string, string, string, bool, map[string]string) (map[string]int, error) {
			return map[string]int{"release": 43, "cdn": 37}, nil
		}
		if _, err := f.orch.completeActive(tx, f.bundle); err != nil {
			t.Fatalf("completeActive 80/80 failed: %v", err)
		}
		if err := f.orch.requireIdle(); err != nil {
			t.Fatalf("requireIdle failed: %v", err)
		}
	}

	// Transaction 1: retire parked domain with atomic push failure & recovery.
	target := buildTarget(source, tip, base, "2026-12-19", []any{}, []any{retireOp}, metadata)
	f.orch.env = cloneEnvMap(f.env)
	f.orch.ghAPI = func(string) (map[string]any, error) { return parkingFaultClone(metadata), nil }
	tx, commit, err := f.orch.persistPrepared(parkingFaultClone(f.record), f.bundle, true)
	if err != nil {
		t.Fatalf("persistPrepared tx1: %v", err)
	}
	if _, _, _, _, err := f.orch.authorizePublication(f.bundle, f.publicationEnv(tx)); err == nil || !strings.Contains(err.Error(), "both exact target refs") {
		t.Fatalf("expected 'both exact target refs', got %v", err)
	}

	hook := filepath.Join(f.remote, "hooks/update")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\n[ \"$1\" != '"+journalStateRef+"' ]\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.applyActive(tx); err == nil || !strings.Contains(err.Error(), "git push failed") {
		t.Fatalf("expected git push failed, got %v", err)
	}
	f.assertRefsUnchanged()
	if sha, _, _ := f.orch.remoteSHA(journalActiveRef); sha != commit {
		t.Fatalf("ACTIVE ref mismatch after rejected push: %s != %s", sha, commit)
	}
	if err := os.Remove(hook); err != nil {
		t.Fatal(err)
	}

	// Resume prepared transaction in a different trusted schedule run.
	f.mustGit("checkout", "--detach", base)
	f.orch.env = cloneEnvMap(f.scheduledEnv(base))
	f.orch.ghAPI = func(string) (map[string]any, error) { return parkingFaultClone(metadata), nil }
	status, err := f.orch.recoverScheduled()
	if err != nil || status != "refs_committed" {
		t.Fatalf("recoverScheduled: status=%q err=%v", status, err)
	}
	if obs, err := f.orch.observe(f.record, nil); err != nil || obs != "BOTH_COMMITTED_UNVERIFIED" {
		t.Fatalf("observe: %q err=%v", obs, err)
	}
	usage1, err := f.orch.reconcileReceipts(f.record["target_main"].(string), target)
	if err != nil {
		t.Fatalf("reconcileReceipts 1: %v", err)
	}
	if usage1["2026-12-19"].(map[string]any)["exclusions"] != json.Number("1") {
		t.Fatalf("unexpected usage1: %v", usage1)
	}
	finishDelivery(tx, commit, metadata)

	// Transaction 2: independent typed recovery from committed retirement.
	retiredMain := f.record["target_main"].(string)
	retiredTip := f.record["target_state"].(string)
	f.mustGit("checkout", "--detach", retiredMain)
	recoverySource := parkingFaultClone(target)

	mkRecReceipt := func(day, runID string) map[string]any {
		mkASN := func(exitIP string) map[string]any {
			return map[string]any{
				"dns": true, "error": nil, "exit_ip": exitIP, "final_host": host, "http": 200,
				"ip": "1.1.1.1", "sha256": strings.Repeat("b", 64), "tls": true,
				"tls_trust_store": "system", "verdict": "ALIVE_RU",
			}
		}
		return map[string]any{
			"asns":          map[string]any{"123": mkASN("8.8.8.8"), "456": mkASN("9.9.9.9")},
			"checked_at":    day + "T01:00:00+00:00",
			"core_snapshot": nil,
			"cycle_key":     day,
			"reasons":       []any{"direct_traffic_candidate"},
			"research":      nil,
			"run_id":        runID,
			"source_sha":    retiredMain,
			"verdict":       "ALIVE_RU",
		}
	}
	recReceipts := []any{mkRecReceipt("2027-01-02", "10"), mkRecReceipt("2027-01-03", "11")}
	recObs := map[string]any{
		"last_cycle":    "2027-01-03",
		"last_run_id":   "11",
		"next_check_on": "2027-01-04",
		"operation_id":  opID,
		"receipts":      recReceipts,
		"status":        "ready_for_recovery",
	}
	recoverySource["recovery_observations"] = map[string]any{host: recObs}

	var curReg map[string]any
	regBytes, err := os.ReadFile(filepath.Join(f.work, "data/retired-domains.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(regBytes, &curReg); err != nil {
		t.Fatal(err)
	}
	curEntry := curReg["domains"].(map[string]any)[host].(map[string]any)
	recEvBase := map[string]any{
		"operation_id":    opID,
		"restored_on":     "2027-01-03",
		"evidence_sha256": parkingFaultDigest(t, map[string]any{"cycles": recReceipts, "reasons": []any{"direct_traffic_candidate"}}),
	}
	recEv := parkingFaultClone(recEvBase)
	recEv["recovery_id"] = parkingFaultDigest(t, recEvBase)
	recoveryOp := map[string]any{
		"kind":                  "parking_recovery",
		"host":                  host,
		"rule":                  "full:" + host,
		"operation_id":          opID,
		"state_row_sha256":      parkingFaultDigest(t, recoverySource["domains"].(map[string]any)[host]),
		"recovery_state_sha256": parkingFaultDigest(t, recObs),
		"registry_entry_sha256": parkingFaultDigest(t, curEntry),
		"cycles":                recReceipts,
		"reasons":               []any{"direct_traffic_candidate"},
		"recovery_event":        recEv,
	}

	recoveryTip := f.stateCommit(retiredTip, recoverySource)
	f.mustGit("push", "origin", recoveryTip+":"+journalStateRef)
	delivered := parkingFaultClone(deliveredMeta)
	f.record["rolling_sha256"] = f.record["dat_sha256"]
	f.record["run_id"] = "789"
	f.env["GITHUB_RUN_ID"] = "789"
	restored := buildTarget(recoverySource, recoveryTip, retiredMain, "2027-01-03", []any{recoveryOp}, []any{}, delivered)

	f.orch.env = cloneEnvMap(f.env)
	f.orch.ghAPI = func(string) (map[string]any, error) { return parkingFaultClone(delivered), nil }
	tx2, commit2, err := f.orch.persistPrepared(parkingFaultClone(f.record), f.bundle, true)
	if err != nil {
		t.Fatalf("persistPrepared tx2: %v", err)
	}
	if _, _, err := f.applyActive(tx2); err != nil {
		t.Fatalf("applyActive tx2: %v", err)
	}
	if tx == tx2 {
		t.Fatal("tx and tx2 must be distinct")
	}
	finishDelivery(tx2, commit2, delivered)

	usage2, err := f.orch.reconcileReceipts(f.record["target_main"].(string), parkingFaultClone(restored))
	if err != nil {
		t.Fatalf("reconcileReceipts 2: %v", err)
	}
	if usage2["2026-12-19"].(map[string]any)["exclusions"] != json.Number("1") || usage2["2027-01-03"].(map[string]any)["promotions"] != json.Number("1") {
		t.Fatalf("unexpected usage2: %v", usage2)
	}
	finalRegRaw, err := f.orch.blob(f.record["target_main"].(string), "data/retired-domains.json")
	if err != nil {
		t.Fatal(err)
	}
	var finalReg map[string]any
	if err := json.Unmarshal(finalRegRaw, &finalReg); err != nil {
		t.Fatal(err)
	}
	if finalReg["domains"].(map[string]any)[host].(map[string]any)["status"] != "restored" {
		t.Fatalf("expected restored status, got %v", finalReg)
	}
	for _, id := range []string{tx, tx2} {
		_, _, comp, err := f.orch.completedRecord(id)
		if err != nil {
			t.Fatalf("completedRecord(%s): %v", id, err)
		}
		wantDL := map[string]any{"release": json.Number("43"), "cdn": json.Number("37")}
		if !reflect.DeepEqual(comp["downloads"], wantDL) {
			t.Fatalf("completed %s downloads=%#v want=%#v", id, comp["downloads"], wantDL)
		}
	}
}
