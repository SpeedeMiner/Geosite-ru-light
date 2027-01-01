package journal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestJournalReceiptAcceptsHistoricalIndentation(t *testing.T) {
	for _, raw := range []string{"{\"a\":1,\"b\":2}\n", "{\n  \"a\": 1,\n  \"b\": 2\n}\n"} {
		if _, err := journalParseReceipt([]byte(raw)); err != nil {
			t.Fatalf("valid receipt rejected: %v", err)
		}
	}
	for _, raw := range []string{"{\"a\":1,\"a\":2}", "{\"b\":2,\"a\":1}", "{\"a\":1} {}"} {
		if _, err := journalParseReceipt([]byte(raw)); err == nil {
			t.Fatalf("noncanonical receipt accepted: %q", raw)
		}
	}
	paths, err := filepath.Glob("../../data/auto-promotion-receipts/*.json")
	if err != nil || len(paths) == 0 {
		t.Fatalf("historical receipts unavailable: %v", err)
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := journalParseReceipt(raw); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
}

func TestJournalDecodeIndentedCompactState(t *testing.T) {
	state := codecFixture(t)
	envelope, err := stateCodecEncode(state)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := stateCodecCanonical(envelope)
	if err != nil {
		t.Fatal(err)
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, raw, "", "  "); err != nil {
		t.Fatal(err)
	}
	got, err := journalDecodeState(pretty.Bytes())
	if err != nil || !journalCanonicalEqual(got, state) {
		t.Fatalf("compact State: %v", err)
	}
}

type journalTestFixture struct {
	t      *testing.T
	root   string
	remote string
	work   string
	bundle string
	record map[string]any
	env    map[string]string
	orch   *Orchestrator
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
	f.mustGit("config", "core.autocrlf", "false")

	f.writeFile(filepath.Join(work, "seed"), []byte("base"))
	f.writeFile(filepath.Join(work, JournalStatePath), []byte(`{"schema_version":1,"domains":{}}`))
	for _, name := range []string{JournalLocal, JournalApproved} {
		f.writeFile(filepath.Join(work, name), []byte("# seed\n"))
	}
	f.mustGit("add", "seed", JournalStatePath, JournalLocal, JournalApproved)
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
	f.mustGit("push", "origin", tip+":"+JournalStateRef)

	inv := deliveryInventory()
	names := make([]string, 0, len(inv))
	for name := range inv {
		names = append(names, name)
		f.writeFile(filepath.Join(bundle, name), []byte("fixture:"+name))
	}
	slices.Sort(names)
	datBytes, _ := os.ReadFile(filepath.Join(bundle, "geosite_RU.dat"))
	datSHA := JournalSHA256(datBytes)
	f.writeFile(filepath.Join(bundle, "geosite_RU.dat.sha256sum"), []byte(datSHA+"  geosite_RU.dat\n"))

	var sealBuf bytes.Buffer
	for _, n := range names {
		raw, _ := os.ReadFile(filepath.Join(bundle, n))
		sealBuf.WriteString(JournalSHA256(raw) + "  " + n + "\n")
	}
	sealBytes := sealBuf.Bytes()
	f.writeFile(filepath.Join(bundle, JournalSealName), sealBytes)

	sourceDigest, _ := JournalLogicalDigest(source)
	rowDigest, _ := JournalLogicalDigest(sourceRow)
	receipt := map[string]any{
		"schema_version":          1,
		"base_main":               base,
		"state_tip":               tip,
		"dry_run":                 false,
		"validation":              "full_build_and_semantic_gate_passed",
		"validated_dat_sha256":    datSHA,
		"validated_bundle_sha256": JournalSHA256(sealBytes),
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
	receiptPath := filepath.Join(JournalReceiptDir, tip+".json")
	rawReceipt, err := journalCanonicalBytes(receipt)
	if err != nil {
		t.Fatal(err)
	}
	f.writeFile(filepath.Join(work, receiptPath), rawReceipt)
	f.applyReceiptFiles(receipt)
	f.mustGit("add", receiptPath, JournalLocal, JournalApproved)
	f.mustGit("commit", "-m", "target main")
	mainCommit := f.mustGit("rev-parse", "HEAD")

	target := deepCopyMap(source)
	targetRow := JournalObject(JournalObject(target["domains"])["fixture.example"])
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
		"bundle_sha256":  JournalSHA256(sealBytes),
		"dat_sha256":     datSHA,
		"rolling_sha256": strings.Repeat("a", 64),
		"floor_sha256":   strings.Repeat("b", 64),
		"receipt_sha256": JournalSHA256(rawReceipt),
		"cycle":          "2026-12-08",
		"run_id":         "123",
		"run_attempt":    "1",
		"event":          "schedule",
	})
	f.env = map[string]string{
		"GITHUB_REF":         JournalMainRef,
		"GITHUB_SHA":         base,
		"GITHUB_EVENT_NAME":  "schedule",
		"GITHUB_RUN_ID":      "123",
		"GITHUB_RUN_ATTEMPT": "1",
	}
	f.orch = f.newOrch(work, f.env)
	return f
}

func (f *journalTestFixture) newOrch(dir string, env map[string]string) *Orchestrator {
	return &Orchestrator{
		git:    JournalGitInDir(dir),
		env:    CloneEnvMap(env),
		cwd:    dir,
		root:   dir,
		stdout: &bytes.Buffer{},
	}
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
	out, err := JournalGitCommand(nil, nil, 64*1024, args...)
	if err != nil {
		f.t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func (f *journalTestFixture) mustGit(args ...string) string {
	f.t.Helper()
	out, err := JournalGitInDir(f.work)(nil, nil, 64*1024, args...)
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
	commit, err := JournalStateWrite(JournalGitInDir(f.work), parent, JournalSHA256(raw), raw)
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
	res, err := JournalReceiptMutation(map[string]any{"receipt": receipt, "files": files})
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
	m, ok, err := f.orch.RemoteSHA(JournalMainRef)
	if err != nil || !ok || m != JournalString(f.record["base_main"]) {
		f.t.Fatalf("main ref changed: got %q ok=%v err=%v", m, ok, err)
	}
	s, ok, err := f.orch.RemoteSHA(JournalStateRef)
	if err != nil || !ok || s != JournalString(f.record["base_state"]) {
		f.t.Fatalf("state ref changed: got %q ok=%v err=%v", s, ok, err)
	}
}

func (f *journalTestFixture) prepare() (string, string, error) {
	f.orch.env = CloneEnvMap(f.env)
	return f.orch.PersistPrepared(f.record, f.bundle, false)
}

func (f *journalTestFixture) activate() (string, string, error) {
	f.orch.env = CloneEnvMap(f.env)
	return f.orch.PersistPrepared(f.record, f.bundle, true)
}

func (f *journalTestFixture) ApplyActive(tx string) (string, string, error) {
	f.orch.env = CloneEnvMap(f.env)
	return f.orch.ApplyActive(tx)
}

func (f *journalTestFixture) publicationEnv(tx string) map[string]string {
	env := CloneEnvMap(f.env)
	env["GITHUB_SHA"] = JournalString(f.record["target_main"])
	env["GEOSITE_PROMOTION_TRANSACTION"] = tx
	env["GEOSITE_ROLLING_ONLY"] = "true"
	env["BUNDLE_SHA"] = JournalString(f.record["bundle_sha256"])
	env["CANDIDATE_SHA"] = JournalString(f.record["dat_sha256"])
	env["ROLLING_SHA"] = JournalString(f.record["rolling_sha256"])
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
	f.mustGit("push", "origin", rawCommit+":"+JournalReleaseRef)
	f.mustGit("push", "origin", JournalString(f.record["target_main"])+":"+JournalRollingRef)
	f.mustGit("switch", "main")

	assets := make([]any, 0, len(inv))
	for name := range inv {
		raw, _ := os.ReadFile(filepath.Join(f.bundle, name))
		assets = append(assets, map[string]any{"name": name, "digest": "sha256:" + JournalSHA256(raw)})
	}
	metadata := deepCopyMap(map[string]any{
		"id":         1,
		"tag_name":   "latest-optimized",
		"draft":      false,
		"prerelease": false,
		"body":       "- Source commit: [`" + JournalString(f.record["target_main"]) + "`]\n- DAT SHA-256: `" + JournalString(f.record["dat_sha256"]) + "`",
		"assets":     assets,
	})
	return tx, commit, rawCommit, metadata
}

func (f *journalTestFixture) completeFixture(tx string, metadata map[string]any, counts map[string]int) (string, error) {
	env := CloneEnvMap(f.env)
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
	candidate, err := journalManifestMap(f.bundle, JournalString(f.record["bundle_sha256"]))
	if err != nil {
		f.t.Fatal(err)
	}
	old := map[string]string{}
	maps.Copy(old, candidate)
	oldDAT := []byte("old rolling DAT")
	old["geosite_RU.dat"] = JournalSHA256(oldDAT)
	oldChecksum := []byte(old["geosite_RU.dat"] + "  geosite_RU.dat\n")
	old["geosite_RU.dat.sha256sum"] = JournalSHA256(oldChecksum)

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
	f.mustGit("push", "origin", rawCommit+":"+JournalReleaseRef)
	tag := JournalString(f.record["base_main"])
	f.mustGit("push", "origin", tag+":"+JournalRollingRef)
	f.mustGit("switch", "main")

	assets := make([]any, 0, len(old))
	for n, h := range old {
		assets = append(assets, map[string]any{"name": n, "digest": "sha256:" + h})
	}
	metadata := deepCopyMap(map[string]any{
		"id": 123, "tag_name": "latest-optimized", "draft": false, "prerelease": false, "assets": assets,
	})

	receiptPath := filepath.Join(JournalReceiptDir, JournalString(f.record["base_state"])+".json")
	rawRec, _ := os.ReadFile(filepath.Join(f.work, receiptPath))
	receipt, _ := stateCodecParse(rawRec)
	receipt["rolling_sha256"] = old["geosite_RU.dat"]
	newRecRaw, _ := journalCanonicalBytes(receipt)
	f.writeFile(filepath.Join(f.work, receiptPath), newRecRaw)
	f.mustGit("add", receiptPath)
	f.mustGit("commit", "--amend", "--no-edit")
	mainCommit := f.mustGit("rev-parse", "HEAD")

	targetRaw, _ := f.orch.Blob(JournalString(f.record["target_state"]), JournalStatePath)
	target, _ := journalDecodeState(targetRaw)
	JournalObject(JournalObject(target["domains"])["fixture.example"])["applied_commit"] = mainCommit
	stateCommit := f.stateCommit(JournalString(f.record["base_state"]), target)

	f.record["schema_version"] = json.Number("2")
	f.record["rolling_sha256"] = old["geosite_RU.dat"]
	f.record["target_main"] = mainCommit
	f.record["target_state"] = stateCommit
	f.record["receipt_sha256"] = JournalSHA256(newRecRaw)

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
	env := CloneEnvMap(f.env)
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
	env := CloneEnvMap(f.env)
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

func TestJournalDurableRoundtripAndIdempotentRetry(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	tx, commit, err := f.prepare()
	if err != nil {
		t.Fatal(err)
	}
	f.assertRefsUnchanged()
	if phase, err := f.orch.Observe(f.record, nil); err != nil || phase != "PREPARED" {
		t.Fatalf("unexpected phase: %q %v", phase, err)
	}
	tx2, commit2, err := f.prepare()
	if err != nil || tx2 != tx || commit2 != commit {
		t.Fatalf("idempotent retry mismatch: %q %q %v", tx2, commit2, err)
	}
	clone := filepath.Join(f.root, "reader")
	f.mustGitRoot("clone", "--no-checkout", "--branch", "main", f.remote, clone)
	reader := f.newOrch(clone, f.env)
	gotCommit, gotRec, err := reader.fetchRecord(tx)
	if err != nil || gotCommit != commit || !journalCanonicalEqual(gotRec, f.record) {
		t.Fatalf("clean clone fetch mismatch: %q %v", gotCommit, err)
	}
	entries, _ := os.ReadDir(f.bundle)
	for _, e := range entries {
		want, _ := os.ReadFile(filepath.Join(f.bundle, e.Name()))
		got, err := reader.Blob(commit, "bundle/"+e.Name())
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("bundle blob %s mismatch: %v", e.Name(), err)
		}
	}
}

func TestJournalPartialAndConflictingRefStates(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	if _, _, err := f.prepare(); err != nil {
		t.Fatal(err)
	}
	f.mustGit("push", "origin", JournalString(f.record["target_main"])+":"+JournalMainRef)
	if p, err := f.orch.Observe(f.record, nil); err != nil || p != "MAIN_COMMITTED" {
		t.Fatalf("expected MAIN_COMMITTED, got %q %v", p, err)
	}
	f.mustGit("push", "origin", JournalString(f.record["target_state"])+":"+JournalStateRef)
	if p, err := f.orch.Observe(f.record, nil); err != nil || p != "BOTH_COMMITTED_UNVERIFIED" {
		t.Fatalf("expected BOTH_COMMITTED_UNVERIFIED, got %q %v", p, err)
	}
	vals := map[string]any{JournalMainRef: f.record["base_main"], JournalStateRef: f.record["target_state"]}
	if p, err := f.orch.Observe(f.record, func(r string) (any, error) { return vals[r], nil }); err != nil || p != "REF_CONFLICT" {
		t.Fatalf("expected REF_CONFLICT, got %q %v", p, err)
	}
}

func TestJournalModifiedBundleOrDescriptorCannotPrepare(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	datPath := filepath.Join(f.bundle, "geosite_RU.dat")
	old, _ := os.ReadFile(datPath)
	f.writeFile(datPath, append(append([]byte{}, old...), []byte("tamper")...))
	_, _, err := f.prepare()
	assertErrContains(t, err, "bundle file hash")
	f.writeFile(datPath, old)
	f.record["receipt_sha256"] = strings.Repeat("c", 64)
	_, _, err = f.prepare()
	assertErrContains(t, err, "receipt hash")
	f.assertRefsUnchanged()
	if out := f.mustGit("ls-remote", "origin", JournalTransactionPrefix+"*"); out != "" {
		t.Fatalf("unexpected journal ref created: %s", out)
	}
}

func TestJournalUntrustedEventAndStaleRefsCannotPrepare(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	badEnv := CloneEnvMap(f.env)
	badEnv["GITHUB_EVENT_NAME"] = "pull_request"
	f.orch.env = badEnv
	_, _, err := f.orch.PersistPrepared(f.record, f.bundle, false)
	assertErrContains(t, err, "trusted current main")
	f.mustGit("push", "origin", JournalString(f.record["target_main"])+":"+JournalMainRef)
	_, _, err = f.prepare()
	assertErrContains(t, err, "source refs moved")
	if out := f.mustGit("ls-remote", "origin", JournalTransactionPrefix+"*"); out != "" {
		t.Fatalf("unexpected journal ref created: %s", out)
	}
}

func TestJournalLostConfirmationRetriesSameImmutableRecord(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	f.orch.fetchRecordFn = func(string) (string, map[string]any, error) {
		return "", nil, errors.New("lost confirmation")
	}
	_, _, err := f.prepare()
	assertErrContains(t, err, "lost confirmation")
	f.assertRefsUnchanged()
	f.orch.fetchRecordFn = nil
	tx, commit, err := f.prepare()
	if err != nil {
		t.Fatal(err)
	}
	gotCommit, gotRec, err := f.orch.fetchRecord(tx)
	if err != nil || gotCommit != commit || !journalCanonicalEqual(gotRec, f.record) {
		t.Fatalf("retry fetch mismatch: %q %v", gotCommit, err)
	}
}

func TestJournalActiveGuardAndAtomicApply(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	if err := f.orch.requireIdle(); err != nil {
		t.Fatal(err)
	}
	tx, commit, err := f.activate()
	if err != nil {
		t.Fatal(err)
	}
	f.assertRefsUnchanged()
	aTx, aCommit, aRec, err := f.orch.readActive()
	if err != nil || aTx != tx || aCommit != commit || !journalCanonicalEqual(aRec, f.record) {
		t.Fatalf("readActive mismatch: %q %q %v", aTx, aCommit, err)
	}
	if tx2, c2, err := f.activate(); err != nil || tx2 != tx || c2 != commit {
		t.Fatalf("idempotent activate mismatch: %q %q %v", tx2, c2, err)
	}
	assertErrContains(t, f.orch.requireIdle(), "unfinished promotion")
	badEnv := CloneEnvMap(f.env)
	badEnv["GITHUB_RUN_ATTEMPT"] = "2"
	f.orch.env = badEnv
	_, _, err = f.orch.ApplyActive(tx)
	assertErrContains(t, err, "exact trusted initiating run")
	f.assertRefsUnchanged()
	m, s, err := f.ApplyActive(tx)
	if err != nil || m != JournalString(f.record["target_main"]) || s != JournalString(f.record["target_state"]) {
		t.Fatalf("ApplyActive mismatch: %q %q %v", m, s, err)
	}
	if p, err := f.orch.Observe(f.record, nil); err != nil || p != "BOTH_COMMITTED_UNVERIFIED" {
		t.Fatalf("expected BOTH_COMMITTED_UNVERIFIED, got %q %v", p, err)
	}
	if a, ok, err := f.orch.RemoteSHA(JournalActiveRef); err != nil || !ok || a != commit {
		t.Fatalf("expected active=%q, got %q %v %v", commit, a, ok, err)
	}
	assertErrContains(t, f.orch.requireIdle(), "unfinished promotion")
	_, _, err = f.ApplyActive(tx)
	assertErrContains(t, err, "no longer match")
}

func TestJournalAtomicRefUpdateRejectedByOneRefHook(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	tx, commit, err := f.activate()
	if err != nil {
		t.Fatal(err)
	}
	hook := filepath.Join(f.remote, "hooks", "update")
	f.writeFile(hook, []byte("#!/bin/sh\n[ \"$1\" != '"+JournalStateRef+"' ]\n"))
	_ = os.Chmod(hook, 0o700)
	_, _, err = f.ApplyActive(tx)
	if !isJournalTransportErr(err) {
		t.Fatalf("expected transport error, got %v", err)
	}
	assertErrContains(t, err, "git push failed")
	f.assertRefsUnchanged()
	if a, _, _ := f.orch.RemoteSHA(JournalActiveRef); a != commit {
		t.Fatalf("active ref changed")
	}
	_ = os.Remove(hook)
	m, s, err := f.ApplyActive(tx)
	if err != nil || m != JournalString(f.record["target_main"]) || s != JournalString(f.record["target_state"]) {
		t.Fatalf("apply after removing hook failed: %v", err)
	}
}

func TestJournalAtomicActivationFailureDoesNotCreatePartialJournal(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	hook := filepath.Join(f.remote, "hooks", "update")
	f.writeFile(hook, []byte("#!/bin/sh\n[ \"$1\" != '"+JournalActiveRef+"' ]\n"))
	_ = os.Chmod(hook, 0o700)
	_, _, err := f.activate()
	if !isJournalTransportErr(err) {
		t.Fatalf("expected transport error, got %v", err)
	}
	assertErrContains(t, err, "git push failed")
	f.assertRefsUnchanged()
	if err := f.orch.requireIdle(); err != nil {
		t.Fatal(err)
	}
	id, _ := journalRecordID(f.record)
	if _, ok, _ := f.orch.RemoteSHA(JournalTransactionPrefix + id); ok {
		t.Fatalf("partial journal ref created")
	}
}

func TestJournalSecondActivationBlockedAndBadPointerFailsClosed(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	_, commit, err := f.activate()
	if err != nil {
		t.Fatal(err)
	}
	other := deepCopyMap(f.record)
	other["run_attempt"] = "2"
	env2 := CloneEnvMap(f.env)
	env2["GITHUB_RUN_ATTEMPT"] = "2"
	f.orch.env = env2
	_, _, err = f.orch.PersistPrepared(other, f.bundle, true)
	assertErrContains(t, err, "unfinished promotion")
	otherID, _ := journalRecordID(other)
	if _, ok, _ := f.orch.RemoteSHA(JournalTransactionPrefix + otherID); ok {
		t.Fatalf("second journal ref created")
	}
	if a, _, _ := f.orch.RemoteSHA(JournalActiveRef); a != commit {
		t.Fatalf("active ref changed")
	}
	f.mustGit("push", "--force", "origin", JournalString(f.record["base_main"])+":"+JournalActiveRef)
	assertErrContains(t, f.orch.requireIdle(), "unfinished promotion")
	if _, _, _, err := f.orch.readActive(); err == nil {
		t.Fatalf("expected error on corrupt active pointer")
	}
	f.assertRefsUnchanged()
}

func TestJournalActivationLostConfirmationPreservesLock(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	f.orch.fetchRecordFn = func(string) (string, map[string]any, error) {
		return "", nil, errors.New("lost confirmation")
	}
	_, _, err := f.activate()
	assertErrContains(t, err, "lost confirmation")
	f.assertRefsUnchanged()
	if _, ok, _ := f.orch.RemoteSHA(JournalActiveRef); !ok {
		t.Fatalf("expected active ref preserved")
	}
	f.orch.fetchRecordFn = nil
	tx, commit, err := f.activate()
	if err != nil {
		t.Fatal(err)
	}
	aTx, aCommit, aRec, err := f.orch.readActive()
	if err != nil || aTx != tx || aCommit != commit || !journalCanonicalEqual(aRec, f.record) {
		t.Fatalf("readActive mismatch: %v", err)
	}
}

func TestJournalOnlyExactActiveRollingBundleIsAuthorized(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	tx, commit, err := f.activate()
	if err != nil {
		t.Fatal(err)
	}
	env := f.publicationEnv(tx)
	_, _, _, _, err = f.orch.AuthorizePublication(f.bundle, env)
	assertErrContains(t, err, "both exact target refs")
	if _, _, err := f.ApplyActive(tx); err != nil {
		t.Fatal(err)
	}
	aTx, aCommit, aRec, ok, err := f.orch.AuthorizePublication(f.bundle, env)
	if err != nil || !ok || aTx != tx || aCommit != commit || !journalCanonicalEqual(aRec, f.record) {
		t.Fatalf("AuthorizePublication failed: %v", err)
	}
	for _, pair := range [][2]string{
		{"GITHUB_RUN_ATTEMPT", "2"},
		{"GEOSITE_ROLLING_ONLY", "false"},
		{"GITHUB_SHA", JournalString(f.record["base_main"])},
		{"BUNDLE_SHA", strings.Repeat("c", 64)},
	} {
		bad := CloneEnvMap(env)
		bad[pair[0]] = pair[1]
		_, _, _, _, err := f.orch.AuthorizePublication(f.bundle, bad)
		assertErrContains(t, err, "publication identity")
	}
	_, _, _, _, err = f.orch.AuthorizePublication(f.bundle, map[string]string{})
	assertErrContains(t, err, "unfinished promotion")
	datPath := filepath.Join(f.bundle, "geosite_RU.dat")
	orig, _ := os.ReadFile(datPath)
	f.writeFile(datPath, append(orig, []byte("bad")...))
	_, _, err2 := func() (string, string, error) {
		a, b, _, _, e := f.orch.AuthorizePublication(f.bundle, env)
		return a, b, e
	}()
	assertErrContains(t, err2, "bundle file hash")
}

func TestJournalDeliveryCompletionRequiresAllChannelsAndIsAtomic(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	tx, commit, raw, metadata := f.prepareDelivery()
	_, err := f.completeFixture(tx, metadata, map[string]int{"release": 43, "cdn": 36})
	assertErrContains(t, err, "incomplete delivery")
	if a, _, _ := f.orch.RemoteSHA(JournalActiveRef); a != commit {
		t.Fatalf("active ref lost")
	}
	if _, ok, _ := f.orch.RemoteSHA(JournalCompletedPrefix + tx); ok {
		t.Fatalf("completed ref created prematurely")
	}
	hook := filepath.Join(f.remote, "hooks", "update")
	f.writeFile(hook, []byte("#!/bin/sh\n[ \"$1\" != '"+JournalActiveRef+"' ]\n"))
	_ = os.Chmod(hook, 0o700)
	_, err = f.completeFixture(tx, metadata, map[string]int{"release": 43, "cdn": 37})
	if !isJournalTransportErr(err) {
		t.Fatalf("expected transport err, got %v", err)
	}
	assertErrContains(t, err, "git push failed")
	if a, _, _ := f.orch.RemoteSHA(JournalActiveRef); a != commit {
		t.Fatalf("active ref lost on hook failure")
	}
	if _, ok, _ := f.orch.RemoteSHA(JournalCompletedPrefix + tx); ok {
		t.Fatalf("completed ref created on hook failure")
	}
	_ = os.Remove(hook)
	done, err := f.completeFixture(tx, metadata, map[string]int{"release": 43, "cdn": 37})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.orch.requireIdle(); err != nil {
		t.Fatal(err)
	}
	if c, _, _ := f.orch.RemoteSHA(JournalCompletedPrefix + tx); c != done {
		t.Fatalf("completed ref mismatch")
	}
	proofRaw, err := f.orch.Blob(done, "delivery.json")
	if err != nil {
		t.Fatal(err)
	}
	proof, _ := stateCodecParse(proofRaw)
	dl := JournalObject(proof["downloads"])
	if !journalCanonicalEqual(dl, map[string]any{"release": 43, "cdn": 37}) ||
		JournalString(proof["journal_commit"]) != commit ||
		JournalString(proof["release_commit"]) != raw {
		t.Fatalf("unexpected delivery proof: %v", proof)
	}
	if p, _, _ := f.orch.RemoteSHA(JournalTransactionPrefix + tx); p != commit {
		t.Fatalf("journal ref changed")
	}
}

func TestJournalDeliveryMetadataMismatchPreservesLock(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	tx, commit, _, metadata := f.prepareDelivery()
	JournalObject(metadata["assets"].([]any)[0])["digest"] = "sha256:" + strings.Repeat("0", 64)
	_, err := f.completeFixture(tx, metadata, map[string]int{"release": 43, "cdn": 37})
	assertErrContains(t, err, "rolling asset digest mismatch")
	if a, _, _ := f.orch.RemoteSHA(JournalActiveRef); a != commit {
		t.Fatalf("active ref lost")
	}
	if _, ok, _ := f.orch.RemoteSHA(JournalCompletedPrefix + tx); ok {
		t.Fatalf("completed ref created")
	}
}

func TestJournalRestoreExactBundleWithoutOriginalDirectory(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	tx, commit, err := f.prepare()
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string][]byte{}
	entries, _ := os.ReadDir(f.bundle)
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(f.bundle, e.Name()))
		expected[e.Name()] = b
	}
	_ = os.RemoveAll(f.bundle)
	restored := filepath.Join(f.root, "restored")
	rec, err := f.orch.restoreBundle(commit, tx, restored)
	if err != nil || !journalCanonicalEqual(rec, f.record) {
		t.Fatalf("restoreBundle failed: %v", err)
	}
	for name, want := range expected {
		got, err := os.ReadFile(filepath.Join(restored, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("restored %s mismatch", name)
		}
	}
	_, err = f.orch.restoreBundle(commit, tx, restored)
	assertErrContains(t, err, "destination already exists")
	f.assertRefsUnchanged()
}

func TestJournalMissingDatAndMixedAssetsAreClassifiedNotPublished(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	_, metadata, _, _ := f.recoveryFixture()
	tx, commit := f.activateRecoveryFixture(metadata)
	if _, _, err := f.ApplyActive(tx); err != nil {
		t.Fatal(err)
	}
	f.mustGit("switch", "fixture-old-release")
	datBytes, _ := os.ReadFile(filepath.Join(f.bundle, "geosite_RU.dat"))
	f.writeFile(filepath.Join(f.work, "geosite_RU.dat"), datBytes)
	f.mustGit("add", "geosite_RU.dat")
	f.mustGit("commit", "-m", "candidate runtime")
	raw := f.mustGit("rev-parse", "HEAD")
	f.mustGit("push", "origin", raw+":"+JournalReleaseRef)
	f.mustGit("switch", "main")

	partial := deepCopyMap(metadata)
	filtered := []any{}
	for _, a := range partial["assets"].([]any) {
		if JournalString(JournalObject(a)["name"]) != "geosite_RU.dat" {
			filtered = append(filtered, a)
		}
	}
	partial["assets"] = filtered
	dest := filepath.Join(f.root, "restored")
	f.orch.env = map[string]string{"GITHUB_REPOSITORY": "fixture/repo"}
	f.orch.ghAPI = func(string) (map[string]any, error) { return deepCopyMap(partial), nil }
	res, err := f.orch.recoveryPreflight(tx, dest)
	if err != nil {
		t.Fatal(err)
	}
	if res["dat_missing"] != true ||
		!journalCanonicalEqual(res["missing"], []string{"geosite_RU.dat"}) ||
		!journalCanonicalEqual(res["replace"], []string{"geosite_RU.dat.sha256sum"}) ||
		JournalString(res["release_commit"]) != raw {
		t.Fatalf("unexpected preflight result: %v", res)
	}
	if err := f.orch.verifyBundle(dest, f.record); err != nil {
		t.Fatal(err)
	}
	if a, _, _ := f.orch.RemoteSHA(JournalActiveRef); a != commit {
		t.Fatalf("active ref changed")
	}
	if _, ok, _ := f.orch.RemoteSHA(JournalCompletedPrefix + tx); ok {
		t.Fatalf("completed ref created")
	}
}

func TestJournalThirdVersionWrongTagAndWrongReleaseIDFailClosed(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	candidate, metadata, tag, raw := f.recoveryFixture()
	for _, key := range []string{"unknown_digest", "duplicate", "null_digest", "unexpected_name", "release_id"} {
		bad := deepCopyMap(metadata)
		assets := bad["assets"].([]any)
		switch key {
		case "unknown_digest":
			JournalObject(assets[0])["digest"] = "sha256:" + strings.Repeat("f", 64)
		case "duplicate":
			bad["assets"] = append(assets, assets[0])
		case "null_digest":
			JournalObject(assets[0])["digest"] = nil
		case "unexpected_name":
			bad["assets"] = append(assets, map[string]any{"name": "unexpected.zip", "digest": "sha256:" + strings.Repeat("a", 64)})
		case "release_id":
			bad["id"] = json.Number("124")
		}
		if _, err := f.orch.classifyRelease(f.record, candidate, bad, tag, raw); err == nil {
			t.Fatalf("expected error for %s", key)
		}
	}
	_, err := f.orch.classifyRelease(f.record, candidate, metadata, strings.Repeat("f", 40), raw)
	assertErrContains(t, err, "rolling tag conflict")
	_, err = f.orch.classifyRelease(f.record, candidate, metadata, tag, JournalString(f.record["target_main"]))
	assertErrContains(t, err, "does not descend directly")
	f.assertRefsUnchanged()
}

func TestJournalBaselineRecheckedBeforeActiveJournalPush(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	_, metadata, _, _ := f.recoveryFixture()
	bad := deepCopyMap(metadata)
	bad["id"] = json.Number("124")
	env := CloneEnvMap(f.env)
	env["GITHUB_REPOSITORY"] = "fixture/repo"
	f.orch.env = env
	f.orch.ghAPI = func(string) (map[string]any, error) { return deepCopyMap(bad), nil }
	_, _, err := f.orch.PersistPrepared(f.record, f.bundle, true)
	assertErrContains(t, err, "release changed before journal push")
	f.assertRefsUnchanged()
	if _, ok, _ := f.orch.RemoteSHA(JournalActiveRef); ok {
		t.Fatalf("active ref created")
	}
}

func TestJournalHistoricalJournalCannotAuthorizeRecovery(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	tx, commit, err := f.activate()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.ApplyActive(tx); err != nil {
		t.Fatal(err)
	}
	_, err = f.orch.recoveryPreflight(tx, filepath.Join(f.root, "restored"))
	assertErrContains(t, err, "baseline mismatch")
	if a, _, _ := f.orch.RemoteSHA(JournalActiveRef); a != commit {
		t.Fatalf("active ref changed")
	}
}

func TestJournalOriginReadyRequiresExactTagAssetsRuntimeAndNotes(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	candidate, metadata, tag, raw := f.recoveryFixture()
	snapshot := map[string]any{
		"missing": []any{}, "replace": []any{}, "obsolete": []any{},
		"tag_commit":     f.record["target_main"],
		"release_commit": strings.Repeat("f", 40),
	}
	metadata["body"] = "- Source commit: [`" + JournalString(f.record["target_main"]) + "`]\n- DAT SHA-256: `" + JournalString(f.record["dat_sha256"]) + "`"
	if ok, err := f.orch.originReady(f.record, candidate, metadata, snapshot); err != nil || !ok {
		t.Fatalf("expected originReady=true, got %v %v", ok, err)
	}
	cases := map[string]any{
		"missing": []any{"geosite_RU.dat"}, "replace": []any{"geosite_RU.dat"},
		"obsolete": []any{"geosite_OLD.srs"}, "tag_commit": tag, "release_commit": raw,
	}
	for k, v := range cases {
		s := deepCopyMap(snapshot)
		s[k] = v
		if ok, err := f.orch.originReady(f.record, candidate, metadata, s); err != nil || ok {
			t.Fatalf("expected originReady=false for %s, got %v %v", k, ok, err)
		}
	}
	badMeta := deepCopyMap(metadata)
	badMeta["body"] = "old"
	if ok, err := f.orch.originReady(f.record, candidate, badMeta, snapshot); err != nil || ok {
		t.Fatalf("expected originReady=false for old body")
	}
}

func TestJournalCDNOnlyRetryDoesNotRepublishOrAcceptPartialDelivery(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	pubCalled, completeCalled, checkCalled := 0, 0, 0
	f.orch.recoveryCheckFn = func(bundle, _ string, _ map[string]string) (map[string]any, error) {
		checkCalled++
		return map[string]any{"origin_ready": true}, nil
	}
	f.orch.runPublisher = func(string, string, map[string]string) error {
		pubCalled++
		return nil
	}
	f.orch.completeActiveFn = func(string, string) (string, error) {
		completeCalled++
		return "", errors.New("partial delivery")
	}
	_, err := f.orch.resumeDelivery("tx", f.bundle, f.work, map[string]string{})
	assertErrContains(t, err, "partial delivery")
	if pubCalled != 0 || completeCalled != 1 || checkCalled != 1 {
		t.Fatalf("unexpected call counts: pub=%d complete=%d check=%d", pubCalled, completeCalled, checkCalled)
	}
}

func TestJournalOriginRepairRequiresVerifiedRecheckBeforeCompletion(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	pubCalled, completeCalled := 0, 0
	f.orch.recoveryCheckFn = func(string, string, map[string]string) (map[string]any, error) {
		return map[string]any{"origin_ready": false}, nil
	}
	f.orch.runPublisher = func(string, string, map[string]string) error {
		pubCalled++
		return nil
	}
	f.orch.completeActiveFn = func(string, string) (string, error) {
		completeCalled++
		return "done", nil
	}
	_, err := f.orch.resumeDelivery("tx", f.bundle, f.work, map[string]string{})
	assertErrContains(t, err, "origin not ready")
	if pubCalled != 1 || completeCalled != 0 {
		t.Fatalf("unexpected counts: pub=%d complete=%d", pubCalled, completeCalled)
	}

	calls := 0
	pubCalled, completeCalled = 0, 0
	f.orch.recoveryCheckFn = func(string, string, map[string]string) (map[string]any, error) {
		calls++
		return map[string]any{"origin_ready": calls > 1}, nil
	}
	done, err := f.orch.resumeDelivery("tx", f.bundle, f.work, map[string]string{})
	if err != nil || done != "done" || pubCalled != 1 || completeCalled != 1 {
		t.Fatalf("unexpected repair result: done=%q err=%v pub=%d complete=%d", done, err, pubCalled, completeCalled)
	}
}

func TestJournalRecoveryCrossRunRequiresExactDispatchAndCommittedRefs(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	_, metadata, _, raw := f.recoveryFixture()
	tx, commit := f.activateRecoveryFixture(metadata)
	env := f.recoveryEnv(tx)
	_, _, _, _, err := f.orch.AuthorizePublication(f.bundle, env)
	assertErrContains(t, err, "both exact target refs")
	if _, _, err := f.ApplyActive(tx); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{
		{"GITHUB_EVENT_NAME", "pull_request"},
		{"GITHUB_REF", "refs/heads/topic"},
		{"GITHUB_SHA", JournalString(f.record["base_main"])},
		{"GEOSITE_RECOVERY_MODE", "false"},
		{"GITHUB_RUN_ID", "bad"},
	} {
		bad := CloneEnvMap(env)
		bad[pair[0]] = pair[1]
		if _, _, _, _, err := f.orch.AuthorizePublication(f.bundle, bad); err == nil {
			t.Fatalf("expected error for %s=%s", pair[0], pair[1])
		}
	}
	eventPath := env["GITHUB_EVENT_PATH"]
	origEvent, _ := os.ReadFile(eventPath)
	for _, pair := range [][2]string{
		{"recovery_transaction", strings.Repeat("f", 64)},
		{"full_weekly_run", "true"},
		{"promotion_publish_only", "true"},
	} {
		ev, _ := JournalParseJSON(origEvent)
		JournalObject(ev["inputs"])[pair[0]] = pair[1]
		b, _ := json.Marshal(ev)
		f.writeFile(eventPath, b)
		_, _, _, _, err := f.orch.AuthorizePublication(f.bundle, env)
		assertErrContains(t, err, "exclusive recovery")
	}
	f.writeFile(eventPath, origEvent)

	partial := deepCopyMap(metadata)
	filtered := []any{}
	for _, a := range partial["assets"].([]any) {
		if JournalString(JournalObject(a)["name"]) != "geosite_RU.dat" {
			filtered = append(filtered, a)
		}
	}
	partial["assets"] = filtered
	supplied := filepath.Join(f.root, "metadata.json")
	b, _ := json.Marshal(partial)
	f.writeFile(supplied, b)
	f.orch.ghAPI = func(string) (map[string]any, error) { return deepCopyMap(partial), nil }
	res, err := f.orch.RecoveryCheck(f.bundle, supplied, env)
	if err != nil || res["dat_missing"] != true || JournalString(res["release_commit"]) != raw {
		t.Fatalf("unexpected RecoveryCheck: %v %v", res, err)
	}
	b2, _ := json.Marshal(metadata)
	f.writeFile(supplied, b2)
	_, err = f.orch.RecoveryCheck(f.bundle, supplied, env)
	assertErrContains(t, err, "publisher release snapshot changed")
	if a, _, _ := f.orch.RemoteSHA(JournalActiveRef); a != commit {
		t.Fatalf("active ref changed")
	}
}

func TestJournalNormalV2CompletionRepairsChangedCDNAndKeepsLockOnFailure(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	_, metadata, _, raw := f.recoveryFixture()
	tx, commit := f.activateRecoveryFixture(metadata)
	if _, _, err := f.ApplyActive(tx); err != nil {
		t.Fatal(err)
	}
	snap := map[string]any{"release_id": metadata["id"], "release_commit": raw, "tag_commit": f.record["target_main"]}
	env := CloneEnvMap(f.env)
	env["GITHUB_REPOSITORY"] = "fixture/repo"
	env["GITHUB_STEP_SUMMARY"] = filepath.Join(f.root, "summary")
	env["GEOSITE_RECOVERY_MODE"] = "false"
	f.orch.env = env
	f.orch.deliverySnapshotFn = func(map[string]any, string, string) (map[string]any, error) { return snap, nil }
	var gotRepair bool
	var gotBaseline map[string]string
	f.orch.verifyDist = func(_, _, _, _ string, repair bool, baseline map[string]string) (map[string]int, error) {
		gotRepair, gotBaseline = repair, baseline
		return map[string]int{"release": 43, "cdn": 36}, nil
	}
	_, err := f.orch.CompleteActive(tx, f.bundle)
	assertErrContains(t, err, "incomplete delivery")
	wantBaseline, _ := journalInventory(JournalObject(f.record["release_baseline"])["assets"])
	if !gotRepair || !maps.Equal(gotBaseline, wantBaseline) {
		t.Fatalf("expected proactive repair with baseline, got repair=%v baseline=%v", gotRepair, gotBaseline)
	}
	if a, _, _ := f.orch.RemoteSHA(JournalActiveRef); a != commit {
		t.Fatalf("active ref lost")
	}
	if _, ok, _ := f.orch.RemoteSHA(JournalCompletedPrefix + tx); ok {
		t.Fatalf("completed ref created")
	}
}

func TestJournalRecoveryCompletionRecordsNewRunAndRetainsLockOnFailedDelivery(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	_, metadata, _, raw := f.recoveryFixture()
	tx, commit := f.activateRecoveryFixture(metadata)
	if _, _, err := f.ApplyActive(tx); err != nil {
		t.Fatal(err)
	}
	f.mustGit("push", "--force", "origin", JournalString(f.record["target_main"])+":"+JournalRollingRef)
	snap := map[string]any{"release_id": metadata["id"], "release_commit": raw, "tag_commit": f.record["target_main"]}
	f.orch.env = f.recoveryEnv(tx)
	f.orch.deliverySnapshotFn = func(map[string]any, string, string) (map[string]any, error) { return snap, nil }
	f.orch.verifyDist = func(string, string, string, string, bool, map[string]string) (map[string]int, error) {
		return map[string]int{"release": 43, "cdn": 36}, nil
	}
	_, err := f.orch.CompleteActive(tx, f.bundle)
	assertErrContains(t, err, "incomplete delivery")
	if a, _, _ := f.orch.RemoteSHA(JournalActiveRef); a != commit {
		t.Fatalf("active ref lost")
	}
	if _, ok, _ := f.orch.RemoteSHA(JournalCompletedPrefix + tx); ok {
		t.Fatalf("completed ref created")
	}
	var gotRepair bool
	var gotBaseline map[string]string
	f.orch.verifyDist = func(_, _, _, _ string, repair bool, baseline map[string]string) (map[string]int, error) {
		gotRepair, gotBaseline = repair, baseline
		return map[string]int{"release": 43, "cdn": 37}, nil
	}
	done, err := f.orch.CompleteActive(tx, f.bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !gotRepair || gotBaseline != nil {
		t.Fatalf("expected recovery repair with nil baseline, got repair=%v baseline=%v", gotRepair, gotBaseline)
	}
	proofRaw, _ := f.orch.Blob(done, "delivery.json")
	proof, _ := stateCodecParse(proofRaw)
	if JournalString(proof["run_id"]) != JournalString(f.record["run_id"]) ||
		JournalString(proof["recovery_run_id"]) != "456" ||
		JournalString(proof["recovery_run_attempt"]) != "2" {
		t.Fatalf("unexpected recovery proof: %v", proof)
	}
	if err := f.orch.requireIdle(); err != nil {
		t.Fatal(err)
	}
}

func TestJournalPreparedRecoveryRequiresBaseDispatchAndUnchangedRelease(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	_, metadata, _, _ := f.recoveryFixture()
	tx, commit := f.activateRecoveryFixture(metadata)
	env := f.recoveryEnv(tx)
	f.orch.env = env
	_, _, err := f.orch.resumePrepared(tx, commit, f.record)
	assertErrContains(t, err, "exact main dispatch")

	env["GITHUB_SHA"] = JournalString(f.record["base_main"])
	f.orch.env = env
	changed := deepCopyMap(JournalObject(f.record["release_baseline"]))
	changed["release_id"] = json.Number("999")
	f.orch.captureBaselineFn = func(string, string) (map[string]any, error) { return changed, nil }
	_, _, err = f.orch.resumePrepared(tx, commit, f.record)
	assertErrContains(t, err, "release baseline changed")
	f.assertRefsUnchanged()

	f.orch.captureBaselineFn = nil
	f.orch.ghAPI = func(string) (map[string]any, error) { return deepCopyMap(metadata), nil }
	m, s, err := f.orch.resumePrepared(tx, commit, f.record)
	if err != nil || m != JournalString(f.record["target_main"]) || s != JournalString(f.record["target_state"]) {
		t.Fatalf("resumePrepared failed: %q %q %v", m, s, err)
	}
	if p, _ := f.orch.Observe(f.record, nil); p != "BOTH_COMMITTED_UNVERIFIED" {
		t.Fatalf("unexpected phase: %s", p)
	}
	if a, _, _ := f.orch.RemoteSHA(JournalActiveRef); a != commit {
		t.Fatalf("active ref changed")
	}
	if _, ok, _ := f.orch.RemoteSHA(JournalCompletedPrefix + tx); ok {
		t.Fatalf("completed ref created")
	}
}

func TestJournalCompletedAcknowledgmentIsReadOnlyAndChecksDeliveryAgain(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	_, metadata, _, raw := f.recoveryFixture()
	tx, _ := f.activateRecoveryFixture(metadata)
	if _, _, err := f.ApplyActive(tx); err != nil {
		t.Fatal(err)
	}
	f.mustGit("push", "--force", "origin", JournalString(f.record["target_main"])+":"+JournalRollingRef)
	snap := map[string]any{"release_id": metadata["id"], "release_commit": raw, "tag_commit": f.record["target_main"]}
	f.orch.env = f.recoveryEnv(tx)
	f.orch.deliverySnapshotFn = func(map[string]any, string, string) (map[string]any, error) { return snap, nil }
	f.orch.verifyDist = func(string, string, string, string, bool, map[string]string) (map[string]int, error) {
		return map[string]int{"release": 43, "cdn": 37}, nil
	}
	done, err := f.orch.CompleteActive(tx, f.bundle)
	if err != nil {
		t.Fatal(err)
	}
	f.orch.env["GITHUB_RUN_ID"] = "789"
	gotDone, _, _, err := f.orch.CompletedRecord(tx)
	if err != nil || gotDone != done {
		t.Fatalf("CompletedRecord failed: %q %v", gotDone, err)
	}
	ackDone, _, err := f.orch.recoverActive(tx)
	if err != nil || ackDone != done {
		t.Fatalf("recoverActive ack failed: %q %v", ackDone, err)
	}
	f.orch.verifyDist = func(string, string, string, string, bool, map[string]string) (map[string]int, error) {
		return map[string]int{"release": 43, "cdn": 36}, nil
	}
	_, _, err = f.orch.recoverActive(tx)
	assertErrContains(t, err, "incomplete delivery")
	f.orch.verifyDist = func(string, string, string, string, bool, map[string]string) (map[string]int, error) {
		return map[string]int{"release": 43, "cdn": 37}, nil
	}
	badSnap := deepCopyMap(snap)
	badSnap["release_id"] = json.Number("999")
	f.orch.deliverySnapshotFn = func(map[string]any, string, string) (map[string]any, error) { return badSnap, nil }
	_, _, err = f.orch.recoverActive(tx)
	assertErrContains(t, err, "snapshot changed")
	if c, _, _ := f.orch.RemoteSHA(JournalCompletedPrefix + tx); c != done {
		t.Fatalf("completed ref changed")
	}
	if _, ok, _ := f.orch.RemoteSHA(JournalActiveRef); ok {
		t.Fatalf("active ref reappeared")
	}
}

func TestJournalUnknownCompletionAndCorruptCompletionFailClosed(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	_, metadata, _, _ := f.recoveryFixture()
	tx, _ := f.activateRecoveryFixture(metadata)
	if _, _, err := f.ApplyActive(tx); err != nil {
		t.Fatal(err)
	}
	_, _, _, err := f.orch.CompletedRecord(tx)
	assertErrContains(t, err, "active promotion")
	f.mustGit("push", "origin", JournalString(f.record["target_main"])+":"+JournalCompletedPrefix+tx)
	f.mustGit("push", "origin", ":"+JournalActiveRef)
	_, _, _, err = f.orch.CompletedRecord(tx)
	assertErrContains(t, err, "does not descend directly")
	if c, _, _ := f.orch.RemoteSHA(JournalCompletedPrefix + tx); c != JournalString(f.record["target_main"]) {
		t.Fatalf("corrupt marker altered")
	}
}

func TestJournalScheduledIdleRequiresExactCurrentMain(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	base := JournalString(f.record["base_main"])
	f.mustGit("checkout", "--detach", base)
	recoverCalled := 0
	f.orch.recoverActiveFn = func(string) (string, bool, error) { recoverCalled++; return "", false, nil }
	f.orch.env = f.scheduledEnv(base)
	disp, err := f.orch.RecoverScheduled()
	if err != nil || disp != "idle" || recoverCalled != 0 {
		t.Fatalf("expected idle, got %q err=%v calls=%d", disp, err, recoverCalled)
	}
	for _, pair := range [][2]string{
		{"GITHUB_EVENT_NAME", "pull_request"},
		{"GEOSITE_SCHEDULE_RECOVERY", "false"},
		{"RECOVERY_TRANSACTION_ID", strings.Repeat("f", 64)},
		{"GITHUB_SHA", strings.Repeat("a", 40)},
	} {
		bad := f.scheduledEnv(base)
		bad[pair[0]] = pair[1]
		f.orch.env = bad
		if _, err := f.orch.RecoverScheduled(); err == nil {
			t.Fatalf("expected error for %s=%s", pair[0], pair[1])
		}
	}
	if recoverCalled != 0 {
		t.Fatalf("recoverActive should not have been called")
	}
	f.assertRefsUnchanged()
}

func TestJournalScheduledPreparedThenNextRunCompletion(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	_, metadata, _, raw := f.recoveryFixture()
	tx, commit := f.activateRecoveryFixture(metadata)
	base := JournalString(f.record["base_main"])
	target := JournalString(f.record["target_main"])

	f.mustGit("checkout", "--detach", base)
	f.orch.env = f.scheduledEnv(base)
	f.orch.ghAPI = func(string) (map[string]any, error) { return deepCopyMap(metadata), nil }
	disp, err := f.orch.RecoverScheduled()
	if err != nil || disp != "refs_committed" {
		t.Fatalf("expected refs_committed, got %q %v", disp, err)
	}
	if p, _ := f.orch.Observe(f.record, nil); p != "BOTH_COMMITTED_UNVERIFIED" {
		t.Fatalf("unexpected phase: %s", p)
	}
	if a, _, _ := f.orch.RemoteSHA(JournalActiveRef); a != commit {
		t.Fatalf("active ref changed")
	}
	if _, ok, _ := f.orch.RemoteSHA(JournalCompletedPrefix + tx); ok {
		t.Fatalf("completed ref created prematurely")
	}
	_, err = f.orch.RecoverScheduled()
	assertErrContains(t, err, "exact current main")

	f.mustGit("checkout", "--detach", target)
	f.mustGit("push", "--force", "origin", target+":"+JournalRollingRef)
	snap := map[string]any{"release_id": metadata["id"], "release_commit": raw, "tag_commit": target}
	f.orch.env = f.scheduledEnv(target)
	f.orch.deliverySnapshotFn = func(map[string]any, string, string) (map[string]any, error) { return snap, nil }
	f.orch.recoverActiveFn = func(transaction string) (string, bool, error) {
		if transaction != tx {
			t.Fatalf("unexpected tx %s", transaction)
		}
		d, err := f.orch.CompleteActive(transaction, f.bundle)
		return d, err == nil, err
	}
	f.orch.verifyDist = func(string, string, string, string, bool, map[string]string) (map[string]int, error) {
		return map[string]int{"release": 43, "cdn": 36}, nil
	}
	_, err = f.orch.RecoverScheduled()
	assertErrContains(t, err, "incomplete delivery")
	if a, _, _ := f.orch.RemoteSHA(JournalActiveRef); a != commit {
		t.Fatalf("active ref lost")
	}
	f.orch.verifyDist = func(string, string, string, string, bool, map[string]string) (map[string]int, error) {
		return map[string]int{"release": 43, "cdn": 37}, nil
	}
	disp, err = f.orch.RecoverScheduled()
	if err != nil || disp != "delivery_verified" {
		t.Fatalf("expected delivery_verified, got %q %v", disp, err)
	}
	_, _, proof, err := f.orch.CompletedRecord(tx)
	if err != nil || JournalString(proof["recovery_run_id"]) != "456" {
		t.Fatalf("unexpected completed proof: %v %v", proof, err)
	}
	disp, err = f.orch.RecoverScheduled()
	if err != nil || disp != "idle" {
		t.Fatalf("expected idle after completion, got %q %v", disp, err)
	}
}

func TestJournalScheduledConflictNeverEntersRecoveryWriter(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	_, metadata, _, _ := f.recoveryFixture()
	tx, commit := f.activateRecoveryFixture(metadata)
	f.mustGit("checkout", "--detach", JournalString(f.record["base_main"]))
	f.mustGit("push", "origin", JournalString(f.record["target_state"])+":"+JournalStateRef)
	recoverCalled := 0
	f.orch.recoverActiveFn = func(string) (string, bool, error) { recoverCalled++; return "", false, nil }
	f.orch.env = f.scheduledEnv(JournalString(f.record["base_main"]))
	_, err := f.orch.RecoverScheduled()
	assertErrContains(t, err, "conflicting active transaction")
	if recoverCalled != 0 {
		t.Fatalf("recoverActive should not be called on conflict")
	}
	if a, _, _ := f.orch.RemoteSHA(JournalActiveRef); a != commit {
		t.Fatalf("active ref changed")
	}
	if _, ok, _ := f.orch.RemoteSHA(JournalCompletedPrefix + tx); ok {
		t.Fatalf("completed ref created")
	}
}

func TestJournalScheduledContextRequiresTransactionAndActualEvent(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	_, metadata, _, _ := f.recoveryFixture()
	tx, _ := f.activateRecoveryFixture(metadata)
	env := f.scheduledEnv(JournalString(f.record["base_main"]))
	env["RECOVERY_TRANSACTION_ID"] = tx
	if ok, err := f.orch.recoveryContext(tx, f.record, env, true); err != nil || !ok {
		t.Fatalf("expected scheduled context true, got %v %v", ok, err)
	}
	for _, pair := range [][2]string{
		{"RECOVERY_TRANSACTION_ID", strings.Repeat("f", 64)},
		{"GEOSITE_SCHEDULE_RECOVERY", "false"},
		{"GITHUB_EVENT_NAME", "push"},
		{"GITHUB_SHA", JournalString(f.record["target_main"])},
	} {
		bad := CloneEnvMap(env)
		bad[pair[0]] = pair[1]
		if _, err := f.orch.recoveryContext(tx, f.record, bad, true); err == nil {
			t.Fatalf("expected error for %s=%s", pair[0], pair[1])
		}
	}
	f.writeFile(env["GITHUB_EVENT_PATH"], []byte(`{"inputs":{"recovery_transaction":"`+tx+`"}}`))
	_, err := f.orch.recoveryContext(tx, f.record, env, true)
	assertErrContains(t, err, "exclusive scheduled recovery")
}

func TestJournalV2TargetStateUnreceiptedMutationRejected(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	f.recoveryFixture()
	targetRaw, _ := f.orch.Blob(JournalString(f.record["target_state"]), JournalStatePath)
	target, _ := journalDecodeState(targetRaw)
	JournalObject(JournalObject(target["domains"])["fixture.example"])["last_asns"] = []any{"12389", "99999"}
	f.record["target_state"] = f.stateCommit(JournalString(f.record["base_state"]), target)
	err := f.orch.validateTargets(f.record)
	assertErrContains(t, err, "unreceipted changes")
	f.assertRefsUnchanged()
}

func TestJournalV2TargetMainExtraFileOrEditRejected(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	f.recoveryFixture()
	original := JournalString(f.record["target_main"])
	for _, name := range []string{"seed", JournalLocal} {
		f.mustGit("reset", "--hard", original)
		p := filepath.Join(f.work, name)
		cur, _ := os.ReadFile(p)
		f.writeFile(p, append(cur, []byte("\nunauthorized.example\n")...))
		f.mustGit("add", name)
		f.mustGit("commit", "--amend", "--no-edit")
		mainCommit := f.mustGit("rev-parse", "HEAD")
		targetRaw, _ := f.orch.Blob(JournalString(f.record["target_state"]), JournalStatePath)
		target, _ := journalDecodeState(targetRaw)
		JournalObject(JournalObject(target["domains"])["fixture.example"])["applied_commit"] = mainCommit
		f.record["target_main"] = mainCommit
		f.record["target_state"] = f.stateCommit(JournalString(f.record["base_state"]), target)
		err := f.orch.validateTargets(f.record)
		assertErrContains(t, err, "target main")
		f.assertRefsUnchanged()
	}
}

func TestJournalV2ReceiptWrongSourceRowDigestRejected(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	f.recoveryFixture()
	receiptPath := filepath.Join(JournalReceiptDir, JournalString(f.record["base_state"])+".json")
	rawRec, _ := os.ReadFile(filepath.Join(f.work, receiptPath))
	receipt, _ := stateCodecParse(rawRec)
	JournalObject(receipt["promotions"].([]any)[0])["state_row_sha256"] = strings.Repeat("f", 64)
	newRaw, _ := journalCanonicalBytes(receipt)
	f.writeFile(filepath.Join(f.work, receiptPath), newRaw)
	f.mustGit("add", receiptPath)
	f.mustGit("commit", "--amend", "--no-edit")
	mainCommit := f.mustGit("rev-parse", "HEAD")
	targetRaw, _ := f.orch.Blob(JournalString(f.record["target_state"]), JournalStatePath)
	target, _ := journalDecodeState(targetRaw)
	JournalObject(JournalObject(target["domains"])["fixture.example"])["applied_commit"] = mainCommit
	f.record["target_main"] = mainCommit
	f.record["target_state"] = f.stateCommit(JournalString(f.record["base_state"]), target)
	f.record["receipt_sha256"] = JournalSHA256(newRaw)
	err := f.orch.validateTargets(f.record)
	assertErrContains(t, err, "source row digest")
	f.assertRefsUnchanged()
}

func TestJournalAtomicCapabilityAbsentNeverFallsBackToSequential(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	setAtomic := func(enabled bool) {
		val := "false"
		if enabled {
			val = "true"
		}
		f.mustGitRoot("--git-dir", f.remote, "config", "receive.advertiseAtomic", val)
	}
	setAtomic(false)
	_, _, err := f.activate()
	if !isJournalTransportErr(err) {
		t.Fatalf("expected transport err, got %v", err)
	}
	assertErrContains(t, err, "git push failed")
	f.assertRefsUnchanged()
	if err := f.orch.requireIdle(); err != nil {
		t.Fatal(err)
	}
	id, _ := journalRecordID(f.record)
	if _, ok, _ := f.orch.RemoteSHA(JournalTransactionPrefix + id); ok {
		t.Fatalf("journal ref created without atomic")
	}
	setAtomic(true)
	tx, commit, err := f.activate()
	if err != nil {
		t.Fatal(err)
	}
	setAtomic(false)
	_, _, err = f.ApplyActive(tx)
	if !isJournalTransportErr(err) {
		t.Fatalf("expected transport err, got %v", err)
	}
	assertErrContains(t, err, "git push failed")
	f.assertRefsUnchanged()
	if a, _, _ := f.orch.RemoteSHA(JournalActiveRef); a != commit {
		t.Fatalf("active ref changed")
	}
	setAtomic(true)
	m, s, err := f.ApplyActive(tx)
	if err != nil || m != JournalString(f.record["target_main"]) || s != JournalString(f.record["target_state"]) {
		t.Fatalf("apply after re-enabling atomic failed: %v", err)
	}
}

func TestJournalAtomicCapabilityAbsentAtCompletionRetainsActive(t *testing.T) {
	t.Parallel()
	f := newJournalTestFixture(t)
	tx, commit, _, metadata := f.prepareDelivery()
	f.mustGitRoot("--git-dir", f.remote, "config", "receive.advertiseAtomic", "false")
	_, err := f.completeFixture(tx, metadata, map[string]int{"release": 43, "cdn": 37})
	if !isJournalTransportErr(err) {
		t.Fatalf("expected transport err, got %v", err)
	}
	assertErrContains(t, err, "git push failed")
	if a, _, _ := f.orch.RemoteSHA(JournalActiveRef); a != commit {
		t.Fatalf("active ref lost")
	}
	if _, ok, _ := f.orch.RemoteSHA(JournalCompletedPrefix + tx); ok {
		t.Fatalf("completed ref created")
	}
	f.mustGitRoot("--git-dir", f.remote, "config", "receive.advertiseAtomic", "true")
	done, err := f.completeFixture(tx, metadata, map[string]int{"release": 43, "cdn": 37})
	if err != nil {
		t.Fatal(err)
	}
	if c, _, _ := f.orch.RemoteSHA(JournalCompletedPrefix + tx); c != done {
		t.Fatalf("completed ref mismatch")
	}
	if err := f.orch.requireIdle(); err != nil {
		t.Fatal(err)
	}
}

func TestJournalCLIOptionOrderPreservesLegacyArgparseContract(t *testing.T) {
	got := journalFlagsFirst([]string{"bundle-dir", "--metadata", "release.json", "--transaction-id", strings.Repeat("a", 64)})
	want := []string{"--metadata", "release.json", "--transaction-id", strings.Repeat("a", 64), "bundle-dir"}
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("unexpected normalized args: got %#v want %#v", got, want)
	}
}

func TestExactTransitionReceiptLookupFailsClosed(t *testing.T) {
	base := strings.Repeat("a", 40)
	target := strings.Repeat("b", 40)
	stateID := strings.Repeat("c", 40)
	state := map[string]any{"schema_version": 1, "domains": map[string]any{}}
	raw, err := journalCanonicalBytes(state)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := journalDecodeState(raw)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := JournalLogicalDigest(decoded)
	if err != nil {
		t.Fatal(err)
	}
	receipt := map[string]any{
		"promotions": []any{}, "exclusions": []any{}, "blocked_by_cap": false,
		"state_sha256":         digest,
		"previous_cycle_usage": map[string]any{"promotions": json.Number("0"), "exclusions": json.Number("0")},
	}
	record := map[string]any{"base_main": base, "target_main": target, "base_state": stateID, "target_state": stateID}
	path := JournalReceiptDir + "/receipt.json"
	failed := false
	orch := &Orchestrator{git: func(_ []string, _ []byte, _ int, args ...string) ([]byte, error) {
		switch {
		case len(args) == 4 && args[0] == "ls-tree" && args[1] == base && args[3] == path:
			failed = true
			return nil, errors.New("injected ls-tree failure")
		case len(args) == 6 && args[0] == "ls-tree":
			return nil, nil
		case len(args) == 4 && args[0] == "ls-tree":
			return []byte("100644 blob " + stateID + "\t" + JournalStatePath), nil
		case len(args) == 3 && args[0] == "cat-file" && args[1] == "-s":
			return []byte(strconv.Itoa(len(raw))), nil
		case len(args) == 3 && args[0] == "cat-file" && args[1] == "blob":
			return raw, nil
		default:
			return nil, fmt.Errorf("unexpected git call: %v", args)
		}
	}}
	err = orch.validateExactTransition(record, receipt, path)
	if !failed || err == nil || !strings.Contains(err.Error(), "check existing promotion receipt") {
		t.Fatalf("lookup failure not propagated: %v (injected=%v)", err, failed)
	}
}

func TestReconcileReceiptsFailsClosedOnListError(t *testing.T) {
	want := errors.New("ls-tree failed")
	o := &Orchestrator{git: func(_ []string, _ []byte, _ int, args ...string) ([]byte, error) {
		if len(args) == 0 || args[0] != "ls-tree" {
			t.Fatalf("unexpected git call: %v", args)
		}
		return nil, want
	}}
	got, err := o.ReconcileReceipts("base", nil)
	if got != nil || !errors.Is(err, want) || !strings.Contains(err.Error(), "list promotion receipts") {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestOrchestratorValidateTransitionEvidenceCarryover(t *testing.T) {
	work := t.TempDir()
	mustGit := func(args ...string) string {
		t.Helper()
		out, err := JournalGitInDir(work)(nil, nil, 64*1024, args...)
		if err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	mustGit("init", "-b", "main")
	mustGit("config", "user.name", "fixture")
	mustGit("config", "user.email", "fixture@example.net")
	mustGit("config", "core.autocrlf", "false")

	regRaw, err := os.ReadFile(filepath.Join("..", "..", "data", "parking-fingerprints.json"))
	if err != nil {
		t.Fatal(err)
	}
	regDst := filepath.Join(work, JournalParkingReg)
	if err := os.MkdirAll(filepath.Dir(regDst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(regDst, regRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", JournalParkingReg)
	mustGit("commit", "-m", "shifted base main")
	shiftedBaseMain := mustGit("rev-parse", "HEAD")
	oldBaseMain := strings.Repeat("a", 40)
	if shiftedBaseMain == oldBaseMain {
		t.Fatal("expected shifted base_main to differ from old source_sha")
	}
	orch := &Orchestrator{git: JournalGitInDir(work), cwd: work, root: work}

	t.Run("parking_retirement_carryover", func(t *testing.T) {
		q, _ := lifecycleFixtures(t, "PARKED")
		baseCycles := vpnAdmissionList(q["cycles"])
		days := []string{"2026-12-01", "2026-12-10", "2026-12-19"}
		cycles := make([]any, 0, len(days))
		for i, day := range days {
			c := deepCopyMap(JournalObject(baseCycles[i%len(baseCycles)]))
			c["cycle_key"] = day
			c["checked_at"] = day + "T12:00:00Z"
			c["run_id"] = strconv.Itoa(i + 1)
			c["source_sha"] = oldBaseMain
			cycles = append(cycles, c)
		}
		host := JournalString(q["host"])
		scope := map[string]any{"exact": true}
		row := map[string]any{
			"domain":              host,
			"rule_type":           "full:",
			"quarantine_status":   "ready_for_parked_exclusion",
			"parking_shadow_only": true,
			"published_rule":      true,
			"cycle_key":           "2026-12-19",
			"last_status":         "PARKED",
			"last_run_id":         "3",
			"last_asns":           []any{"1", "2"},
			"parking_receipts":    cycles,
			"parking_scope":       scope,
		}
		rowDigest, err := JournalLogicalDigest(row)
		if err != nil {
			t.Fatal(err)
		}
		op := map[string]any{
			"kind":             JournalParkingKind,
			"host":             host,
			"rule":             "full:" + host,
			"state_row_sha256": rowDigest,
			"cycles":           cycles,
			"scope":            scope,
			"registry_entry":   map[string]any{},
		}
		state := map[string]any{"domains": map[string]any{host: row}}

		for _, tc := range []struct {
			cycle   string
			wantErr bool
		}{
			{"2026-12-20", false},
			{"2026-12-26", false},
			{"2026-12-27", true},
		} {
			receipt := map[string]any{
				"cycle_key":  tc.cycle,
				"base_main":  shiftedBaseMain,
				"promotions": []any{},
				"exclusions": []any{op},
			}
			err := orch.validateTransitionEvidence(state, receipt, nil)
			if tc.wantErr {
				assertErrContains(t, err, "parking operation missing current source-bound State proof")
			} else if err != nil {
				t.Fatalf("cycle %s: unexpected error: %v", tc.cycle, err)
			}
		}
	})

	t.Run("parking_recovery_carryover", func(t *testing.T) {
		q, _ := lifecycleFixtures(t, "ALIVE_RU")
		baseCycles := vpnAdmissionList(q["cycles"])
		days := []string{"2026-12-16", "2026-12-17"}
		cycles := make([]any, 0, len(days))
		for i, day := range days {
			c := deepCopyMap(JournalObject(baseCycles[i]))
			c["cycle_key"] = day
			c["checked_at"] = day + "T12:00:00Z"
			c["run_id"] = strconv.Itoa(i + 1)
			c["source_sha"] = oldBaseMain
			cycles = append(cycles, c)
		}
		host := JournalString(q["host"])
		opID := strings.Repeat("b", 64)
		row := map[string]any{
			"domain":                  host,
			"rule_type":               "full:",
			"quarantine_status":       "excluded",
			"parking_shadow_only":     false,
			"retirement_operation_id": opID,
		}
		obs := map[string]any{
			"status":       "ready_for_recovery",
			"operation_id": opID,
			"last_cycle":   "2026-12-17",
			"receipts":     cycles,
		}
		rowDigest, err := JournalLogicalDigest(row)
		if err != nil {
			t.Fatal(err)
		}
		obsDigest, err := JournalLogicalDigest(obs)
		if err != nil {
			t.Fatal(err)
		}
		reasons := []any{"trusted_external_ru_feed"}
		evHash, err := JournalLogicalDigest(map[string]any{"cycles": cycles, "reasons": reasons})
		if err != nil {
			t.Fatal(err)
		}
		expectedEv := map[string]any{
			"operation_id":    opID,
			"restored_on":     "2026-12-17",
			"evidence_sha256": evHash,
		}
		recID, err := JournalLogicalDigest(expectedEv)
		if err != nil {
			t.Fatal(err)
		}
		expectedEv["recovery_id"] = recID
		op := map[string]any{
			"kind":                  JournalRecoveryKind,
			"host":                  host,
			"rule":                  "full:" + host,
			"operation_id":          opID,
			"state_row_sha256":      rowDigest,
			"recovery_state_sha256": obsDigest,
			"registry_entry_sha256": strings.Repeat("c", 64),
			"cycles":                cycles,
			"reasons":               reasons,
			"recovery_event":        expectedEv,
		}
		state := map[string]any{
			"domains":               map[string]any{host: row},
			"recovery_observations": map[string]any{host: obs},
		}

		for _, tc := range []struct {
			cycle   string
			wantErr bool
		}{
			{"2026-12-18", false},
			{"2026-12-24", false},
			{"2026-12-25", true},
		} {
			receipt := map[string]any{
				"cycle_key":  tc.cycle,
				"base_main":  shiftedBaseMain,
				"promotions": []any{op},
				"exclusions": []any{},
			}
			err := orch.validateTransitionEvidence(state, receipt, nil)
			if tc.wantErr {
				assertErrContains(t, err, "missing current recovery proof")
			} else if err != nil {
				t.Fatalf("cycle %s: unexpected error: %v", tc.cycle, err)
			}
		}
	})
}
