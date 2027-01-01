package main

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/journal"
)

func admissionFixture() (map[string]any, map[string]bool) {
	cycle := func(day, run string) map[string]any {
		asns := map[string]any{}
		for id, ip := range map[string]string{"1": "1.1.1.1", "2": "8.8.4.4"} {
			asns[id] = map[string]any{"verdict": "ALIVE_RU", "dns": true, "tls": true, "ip": "8.8.8.8", "exit_ip": ip, "sha256": strings.Repeat("d", 64)}
		}
		return map[string]any{"cycle_key": day, "checked_at": day + "T12:00:00Z", "run_id": run, "source_sha": strings.Repeat("a", 40), "verdict": "ALIVE_RU", "asns": asns, "reasons": []any{"trusted_external_ru_feed"}}
	}
	row := map[string]any{"domain": "api.example.net", "source": "external_candidate", "cycle_key": "2026-12-17", "last_run_id": "2", "last_asns": []any{"1", "2"}, "last_status": "ALIVE_RU", "quarantine_status": "ready_for_promotion", "consecutive_success_cycles": json.Number("2"), "success_receipts": []any{cycle("2026-12-16", "1"), cycle("2026-12-17", "2")}}
	return row, map[string]bool{"1.1.1.1": true, "8.8.4.4": true, "8.8.8.8": true}
}

func lifecycleFixtures(t *testing.T, kind string) (map[string]any, *parkingRegistry) {
	t.Helper()
	reg, err := readParkingRegistry("../../data/parking-fingerprints.json")
	if err != nil {
		t.Fatal(err)
	}
	row, _ := admissionFixture()
	cycles := vpnAdmissionList(row["success_receipts"])
	if kind == "PARKED" {
		extra, _ := admissionFixture()
		first := journalObject(vpnAdmissionList(extra["success_receipts"])[0])
		first["run_id"] = "0"
		cycles = append([]any{first}, cycles...)
	}
	for i, raw := range cycles {
		c := journalObject(raw)
		c["verdict"] = kind
		if kind != "ALIVE_RU" {
			days := []string{"2026-12-08", "2026-12-17"}
			if kind == "PARKED" {
				days = []string{"2026-11-29", "2026-12-08", "2026-12-17"}
			}
			day := days[i]
			c["cycle_key"] = day
			c["checked_at"] = day + "T12:00:00Z"
		}
		for _, a := range journalObject(c["asns"]) {
			proof := journalObject(a)
			proof["verdict"] = kind
			switch kind {
			case "PARKED":
				proof["final_host"] = row["domain"]
				proof["parking"] = map[string]any{"registry_sha256": reg.digest, "categories": []any{"dns_ns", "html_content"}, "strong_page": true, "fingerprints": []any{"expired_ru", "registrar_parking_dns"}}
			case "UNKNOWN":
				proof["final_host"] = row["domain"]
				proof["http"] = json.Number("410")
				proof["first_tls_trust_store"] = "system"
				proof["service_closed"] = map[string]any{"registry_sha256": reg.digest, "http_status": json.Number("410"), "markers": []any{"shutdown_ru"}, "dns_categories": []any{"dns_ns"}, "dns_fingerprints": []any{"registrar_parking_dns"}}
			case "ALIVE_RU":
				proof["http"] = json.Number("200")
				proof["tls_trust_store"] = "system"
				proof["final_host"] = row["domain"]
			}
		}
	}
	row["last_status"] = kind
	return map[string]any{"cycles": cycles, "host": row["domain"], "row": row, "current": true, "public_ips": []any{"1.1.1.1", "8.8.4.4", "8.8.8.8"}}, reg
}

func lifecycleScopeFixture() (string, string, string, map[string]any) {
	host, cycle, run := "old.example.net", "2026-12-19", "123"
	scope := map[string]any{
		"cycle_key": cycle, "run_id": run,
		"registration": map[string]any{
			"registrable_domain": "example.net", "status": "registered",
			"dns": map[string]any{"status": "delegated", "answers": []any{
				map[string]any{"ns": "ns1.example.net", "ip": "1.1.1.1", "rcode": "NOERROR", "ns_referral": true},
			}},
			"rdap": map[string]any{"status": "registered", "http": json.Number("200"),
				"url": "https://rdap.example.net/domain/example.net"},
		},
	}
	return host, cycle, run, scope
}

type journalTestFixture struct {
	t      *testing.T
	root   string
	remote string
	work   string
	bundle string
	record map[string]any
	env    map[string]string
	orch   *journalOrchestrator
}

func newJournalTestFixture(t *testing.T) *journalTestFixture {
	t.Helper()
	root := t.TempDir()
	remote := filepath.Join(root, "remote.git")
	work := filepath.Join(root, "work")
	bundle := filepath.Join(root, "bundle")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(bundle, 0o755); err != nil {
		t.Fatal(err)
	}
	f := &journalTestFixture{t: t, root: root, remote: remote, work: work, bundle: bundle}
	f.mustGitRoot("init", "--bare", remote)
	f.mustGit("init", "-b", "main")
	f.mustGit("config", "user.name", "fixture")
	f.mustGit("config", "user.email", "fixture@example.net")

	f.writeFile(filepath.Join(work, "seed"), []byte("base"))
	f.writeFile(filepath.Join(work, journalStatePath), []byte(`{"schema_version":1,"domains":{}}`))
	for _, name := range []string{journalLocal, journalApproved} {
		f.writeFile(filepath.Join(work, name), []byte("# seed\n"))
	}
	f.mustGit("add", "seed", journalStatePath, journalLocal, journalApproved)
	f.mustGit("commit", "-m", "base")
	base := f.mustGit("rev-parse", "HEAD")
	f.mustGit("remote", "add", "origin", remote)
	f.mustGit("push", "origin", "main")

	sourceRow := map[string]any{
		"domain":                     "fixture.example",
		"rule_type":                  "full:",
		"source":                     "external_candidate",
		"quarantine_status":          "ready_for_promotion",
		"last_status":                "ALIVE_RU",
		"last_run_id":                "123",
		"last_asns":                  []any{"12389", "12714"},
		"consecutive_success_cycles": 2,
		"consecutive_failure_cycles": 0,
		"last_week_key":              "2026-12-07",
		"last_checked_at":            "2026-12-08T09:00:00Z",
	}
	source := map[string]any{
		"schema_version": 1,
		"domains":        map[string]any{"fixture.example": sourceRow},
	}
	tip := f.stateCommit(base, source)
	f.mustGit("push", "origin", tip+":"+journalStateRef)

	inv := deliveryInventory()
	names := make([]string, 0, len(inv))
	for name := range inv {
		names = append(names, name)
		f.writeFile(filepath.Join(bundle, name), []byte("fixture:"+name))
	}
	slices.Sort(names)
	datBytes, _ := os.ReadFile(filepath.Join(bundle, "geosite_RU.dat"))
	datSHA := journalSHA256(datBytes)
	f.writeFile(filepath.Join(bundle, "geosite_RU.dat.sha256sum"), []byte(datSHA+"  geosite_RU.dat\n"))

	var sealBuf bytes.Buffer
	for _, n := range names {
		raw, _ := os.ReadFile(filepath.Join(bundle, n))
		sealBuf.WriteString(journalSHA256(raw) + "  " + n + "\n")
	}
	sealBytes := sealBuf.Bytes()
	f.writeFile(filepath.Join(bundle, journalSealName), sealBytes)

	sourceDigest, _ := journalLogicalDigest(source)
	rowDigest, _ := journalLogicalDigest(sourceRow)
	receipt := map[string]any{
		"schema_version":          1,
		"base_main":               base,
		"state_tip":               tip,
		"dry_run":                 false,
		"validation":              "full_build_and_semantic_gate_passed",
		"validated_dat_sha256":    datSHA,
		"validated_bundle_sha256": journalSHA256(sealBytes),
		"rolling_sha256":          strings.Repeat("a", 64),
		"cycle_key":               "2026-12-08",
		"state_sha256":            sourceDigest,
		"blocked_by_cap":          false,
		"previous_cycle_usage":    map[string]any{"promotions": 0, "exclusions": 0},
		"promotions": []any{map[string]any{
			"host":             "fixture.example",
			"rule":             "full:fixture.example",
			"state_row_sha256": rowDigest,
		}},
		"exclusions": []any{},
	}
	receiptPath := filepath.Join(journalReceiptDir, tip+".json")
	rawReceipt, err := journalCanonicalBytes(receipt)
	if err != nil {
		t.Fatal(err)
	}
	f.writeFile(filepath.Join(work, receiptPath), rawReceipt)
	f.applyReceiptFiles(receipt)
	f.mustGit("add", receiptPath, journalLocal, journalApproved)
	f.mustGit("commit", "-m", "target main")
	mainCommit := f.mustGit("rev-parse", "HEAD")

	target := deepCopyMap(source)
	targetRow := journalObject(journalObject(target["domains"])["fixture.example"])
	targetRow["quarantine_status"] = "promoted"
	targetRow["applied_commit"] = mainCommit
	targetRow["applied_at"] = "2026-12-08T09:40:00+00:00"
	stateCommit := f.stateCommit(tip, target)

	f.record = deepCopyMap(map[string]any{
		"schema_version": 1,
		"phase":          "PREPARED",
		"base_main":      base,
		"base_state":     tip,
		"target_main":    mainCommit,
		"target_state":   stateCommit,
		"bundle_sha256":  journalSHA256(sealBytes),
		"dat_sha256":     datSHA,
		"rolling_sha256": strings.Repeat("a", 64),
		"floor_sha256":   strings.Repeat("b", 64),
		"receipt_sha256": journalSHA256(rawReceipt),
		"cycle":          "2026-12-08",
		"run_id":         "123",
		"run_attempt":    "1",
		"event":          "schedule",
	})
	f.env = map[string]string{
		"GITHUB_REF":         journalMainRef,
		"GITHUB_SHA":         base,
		"GITHUB_EVENT_NAME":  "schedule",
		"GITHUB_RUN_ID":      "123",
		"GITHUB_RUN_ATTEMPT": "1",
	}
	f.orch = f.newOrch(work, f.env)
	return f
}

func (f *journalTestFixture) newOrch(dir string, env map[string]string) *journalOrchestrator {
	orch, err := journal.NewConfiguredJournalOrchestrator(dir, env, journalGitInDir(dir), nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return &journalOrchestrator{Orchestrator: orch, env: cloneEnvMap(env)}
}

func (f *journalTestFixture) writeFile(path string, data []byte) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *journalTestFixture) mustGitRoot(args ...string) string {
	f.t.Helper()
	out, err := journalGitCommand(nil, nil, 64*1024, args...)
	if err != nil {
		f.t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func (f *journalTestFixture) mustGit(args ...string) string {
	f.t.Helper()
	out, err := journalGitInDir(f.work)(nil, nil, 64*1024, args...)
	if err != nil {
		f.t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func (f *journalTestFixture) stateCommit(parent string, state map[string]any) string {
	f.t.Helper()
	raw, err := journalCanonicalBytes(state)
	if err != nil {
		f.t.Fatal(err)
	}
	commit, err := journalStateWrite(journalGitInDir(f.work), parent, journalSHA256(raw), raw)
	if err != nil {
		f.t.Fatal(err)
	}
	return commit
}

func (f *journalTestFixture) applyReceiptFiles(receipt map[string]any) {
	f.t.Helper()
	paths, err := journalMutationPaths(receipt)
	if err != nil {
		f.t.Fatal(err)
	}
	files := map[string]any{}
	for _, p := range paths {
		raw, err := os.ReadFile(filepath.Join(f.work, p))
		if err != nil {
			f.t.Fatal(err)
		}
		files[p] = string(raw)
	}
	res, err := journalReceiptMutation(map[string]any{"receipt": receipt, "files": files})
	if err != nil {
		f.t.Fatal(err)
	}
	for p, content := range res.(map[string]string) {
		f.writeFile(filepath.Join(f.work, p), []byte(content))
	}
}

func deepCopyMap(m map[string]any) map[string]any {
	raw, _ := json.Marshal(m)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out map[string]any
	_ = dec.Decode(&out)
	return out
}

func assertErrContains(t *testing.T, err error, substr string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error containing %q, got nil", substr)
	}
	if !strings.Contains(err.Error(), substr) {
		t.Fatalf("expected error containing %q, got %q", substr, err.Error())
	}
}

func (f *journalTestFixture) assertRefsUnchanged() {
	f.t.Helper()
	m, ok, err := f.orch.RemoteSHA(journalMainRef)
	if err != nil || !ok || m != journalString(f.record["base_main"]) {
		f.t.Fatalf("main ref changed: got %q ok=%v err=%v", m, ok, err)
	}
	s, ok, err := f.orch.RemoteSHA(journalStateRef)
	if err != nil || !ok || s != journalString(f.record["base_state"]) {
		f.t.Fatalf("state ref changed: got %q ok=%v err=%v", s, ok, err)
	}
}

func (f *journalTestFixture) prepare() (string, string, error) {
	f.orch.env = cloneEnvMap(f.env)
	return f.orch.PersistPrepared(f.record, f.bundle, false)
}

func (f *journalTestFixture) activate() (string, string, error) {
	f.orch.env = cloneEnvMap(f.env)
	return f.orch.PersistPrepared(f.record, f.bundle, true)
}

func (f *journalTestFixture) applyActive(tx string) (string, string, error) {
	return f.orch.ApplyActive(tx)
}

func (f *journalTestFixture) ApplyActive(tx string) (string, string, error) {
	f.orch.env = cloneEnvMap(f.env)
	return f.orch.ApplyActive(tx)
}

func (f *journalTestFixture) publicationEnv(tx string) map[string]string {
	env := cloneEnvMap(f.env)
	env["GITHUB_SHA"] = journalString(f.record["target_main"])
	env["GEOSITE_PROMOTION_TRANSACTION"] = tx
	env["GEOSITE_ROLLING_ONLY"] = "true"
	env["BUNDLE_SHA"] = journalString(f.record["bundle_sha256"])
	env["CANDIDATE_SHA"] = journalString(f.record["dat_sha256"])
	env["ROLLING_SHA"] = journalString(f.record["rolling_sha256"])
	return env
}

func (f *journalTestFixture) prepareDelivery() (string, string, string, map[string]any) {
	f.t.Helper()
	tx, commit, err := f.activate()
	if err != nil {
		f.t.Fatal(err)
	}
	if _, _, err := f.ApplyActive(tx); err != nil {
		f.t.Fatal(err)
	}
	inv := deliveryInventory()
	f.mustGit("switch", "--orphan", "fixture-release")
	for name, isCDN := range inv {
		if isCDN {
			raw, _ := os.ReadFile(filepath.Join(f.bundle, name))
			f.writeFile(filepath.Join(f.work, name), raw)
		}
	}
	f.mustGit("add", ".")
	f.mustGit("commit", "-m", "fixture delivery")
	rawCommit := f.mustGit("rev-parse", "HEAD")
	f.mustGit("push", "origin", rawCommit+":"+journalReleaseRef)
	f.mustGit("push", "origin", journalString(f.record["target_main"])+":"+journalRollingRef)
	f.mustGit("switch", "main")

	assets := make([]any, 0, len(inv))
	for name := range inv {
		raw, _ := os.ReadFile(filepath.Join(f.bundle, name))
		assets = append(assets, map[string]any{"name": name, "digest": "sha256:" + journalSHA256(raw)})
	}
	metadata := deepCopyMap(map[string]any{
		"id":         1,
		"tag_name":   "latest-optimized",
		"draft":      false,
		"prerelease": false,
		"body":       "- Source commit: [`" + journalString(f.record["target_main"]) + "`]\n- DAT SHA-256: `" + journalString(f.record["dat_sha256"]) + "`",
		"assets":     assets,
	})
	return tx, commit, rawCommit, metadata
}

func (f *journalTestFixture) completeFixture(tx string, metadata map[string]any, counts map[string]int) (string, error) {
	env := cloneEnvMap(f.env)
	env["GITHUB_REPOSITORY"] = "fixture/repo"
	env["GITHUB_STEP_SUMMARY"] = filepath.Join(f.root, "summary")
	f.orch.env = env
	f.orch.ghAPI = func(string) (map[string]any, error) { return deepCopyMap(metadata), nil }
	f.orch.verifyDist = func(string, string, string, string, bool, map[string]string) (map[string]int, error) {
		return counts, nil
	}
	return f.orch.CompleteActive(tx, f.bundle)
}

func (f *journalTestFixture) recoveryFixture() (map[string]string, map[string]any, string, string) {
	f.t.Helper()
	candidate, err := journalManifestMap(f.bundle, journalString(f.record["bundle_sha256"]))
	if err != nil {
		f.t.Fatal(err)
	}
	old := map[string]string{}
	maps.Copy(old, candidate)
	oldDAT := []byte("old rolling DAT")
	old["geosite_RU.dat"] = journalSHA256(oldDAT)
	oldChecksum := []byte(old["geosite_RU.dat"] + "  geosite_RU.dat\n")
	old["geosite_RU.dat.sha256sum"] = journalSHA256(oldChecksum)

	inv := deliveryInventory()
	f.mustGit("switch", "--orphan", "fixture-old-release")
	for name, isCDN := range inv {
		if isCDN {
			if name == "geosite_RU.dat" {
				f.writeFile(filepath.Join(f.work, name), oldDAT)
			} else {
				raw, _ := os.ReadFile(filepath.Join(f.bundle, name))
				f.writeFile(filepath.Join(f.work, name), raw)
			}
		}
	}
	f.mustGit("add", ".")
	f.mustGit("commit", "-m", "old raw delivery")
	rawCommit := f.mustGit("rev-parse", "HEAD")
	f.mustGit("push", "origin", rawCommit+":"+journalReleaseRef)
	tag := journalString(f.record["base_main"])
	f.mustGit("push", "origin", tag+":"+journalRollingRef)
	f.mustGit("switch", "main")

	assets := make([]any, 0, len(old))
	for n, h := range old {
		assets = append(assets, map[string]any{"name": n, "digest": "sha256:" + h})
	}
	metadata := deepCopyMap(map[string]any{
		"id": 123, "tag_name": "latest-optimized", "draft": false, "prerelease": false, "assets": assets,
	})

	receiptPath := filepath.Join(journalReceiptDir, journalString(f.record["base_state"])+".json")
	rawRec, _ := os.ReadFile(filepath.Join(f.work, receiptPath))
	receipt, _ := stateCodecParse(rawRec)
	receipt["rolling_sha256"] = old["geosite_RU.dat"]
	newRecRaw, _ := journalCanonicalBytes(receipt)
	f.writeFile(filepath.Join(f.work, receiptPath), newRecRaw)
	f.mustGit("add", receiptPath)
	f.mustGit("commit", "--amend", "--no-edit")
	mainCommit := f.mustGit("rev-parse", "HEAD")

	targetRaw, _ := f.orch.Blob(journalString(f.record["target_state"]), journalStatePath)
	target, _ := journalDecodeState(targetRaw)
	journalObject(journalObject(target["domains"])["fixture.example"])["applied_commit"] = mainCommit
	stateCommit := f.stateCommit(journalString(f.record["base_state"]), target)

	f.record["schema_version"] = json.Number("2")
	f.record["rolling_sha256"] = old["geosite_RU.dat"]
	f.record["target_main"] = mainCommit
	f.record["target_state"] = stateCommit
	f.record["receipt_sha256"] = journalSHA256(newRecRaw)

	f.orch.ghAPI = func(string) (map[string]any, error) { return deepCopyMap(metadata), nil }
	baseline, err := f.orch.CaptureBaseline(old["geosite_RU.dat"], "fixture/repo")
	if err != nil {
		f.t.Fatal(err)
	}
	f.record["release_baseline"] = baseline
	return candidate, metadata, tag, rawCommit
}

func (f *journalTestFixture) activateRecoveryFixture(metadata map[string]any) (string, string) {
	f.t.Helper()
	env := cloneEnvMap(f.env)
	env["GITHUB_REPOSITORY"] = "fixture/repo"
	f.orch.env = env
	f.orch.ghAPI = func(string) (map[string]any, error) { return deepCopyMap(metadata), nil }
	tx, commit, err := f.orch.PersistPrepared(f.record, f.bundle, true)
	if err != nil {
		f.t.Fatal(err)
	}
	return tx, commit
}

func (f *journalTestFixture) recoveryEnv(tx string) map[string]string {
	eventPath := filepath.Join(f.root, "event.json")
	f.writeFile(eventPath, []byte(`{"inputs":{"recovery_transaction":"`+tx+`","full_weekly_run":"false"}}`))
	env := f.publicationEnv(tx)
	env["GEOSITE_RECOVERY_MODE"] = "true"
	env["GITHUB_EVENT_NAME"] = "workflow_dispatch"
	env["GITHUB_RUN_ID"] = "456"
	env["GITHUB_RUN_ATTEMPT"] = "2"
	env["GITHUB_EVENT_PATH"] = eventPath
	env["GITHUB_REPOSITORY"] = "fixture/repo"
	env["GITHUB_STEP_SUMMARY"] = filepath.Join(f.root, "summary")
	return env
}

func (f *journalTestFixture) scheduledEnv(sha string) map[string]string {
	eventPath := filepath.Join(f.root, "schedule-event.json")
	f.writeFile(eventPath, []byte(`{"schedule":"0 0 * * *"}`))
	env := cloneEnvMap(f.env)
	env["GITHUB_SHA"] = sha
	env["GITHUB_EVENT_NAME"] = "schedule"
	env["GITHUB_RUN_ID"] = "456"
	env["GITHUB_RUN_ATTEMPT"] = "1"
	env["GITHUB_EVENT_PATH"] = eventPath
	env["GITHUB_REPOSITORY"] = "fixture/repo"
	env["GITHUB_STEP_SUMMARY"] = filepath.Join(f.root, "summary")
	env["GEOSITE_RECOVERY_MODE"] = "true"
	env["GEOSITE_SCHEDULE_RECOVERY"] = "true"
	env["RECOVERY_TRANSACTION_ID"] = ""
	return env
}

// --- 36 ported tests from tools/test_promotion_transaction_journal.py ---
