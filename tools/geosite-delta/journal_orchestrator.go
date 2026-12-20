package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	journalReceiptDir    = "data/auto-promotion-receipts"
	journalSealName      = "release-bundle.sha256sum"
	journalMaxFileBytes  = 16 * 1024 * 1024
	journalRecoveryKind  = "parking_recovery"
	journalParkingKind   = "parking_retirement"
	journalSeedsPath     = "data/corporate_discovery_seeds.tsv"
	journalTrafficPath   = "data/auto-direct-traffic-candidates.tsv"
	journalParkingReg    = "data/parking-fingerprints.json"
	journalPublicIPsPath = "data/public_ips.txt"
)

var (
	journalRepoPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	journalPosInt      = regexp.MustCompile(`^[1-9][0-9]*$`)
)

// journalTransportError distinguishes Git transport failures (ls-remote/fetch/push)
// from deterministic validation/policy errors.
type journalTransportError struct {
	msg string
	err error
}

func (e *journalTransportError) Error() string { return e.msg }
func (e *journalTransportError) Unwrap() error { return e.err }

func isJournalTransportErr(err error) bool {
	var te *journalTransportError
	return errors.As(err, &te)
}

func wrapJournalRemoteErr(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "git ls-remote failed") ||
		strings.HasPrefix(msg, "git fetch failed") ||
		strings.HasPrefix(msg, "git push failed") {
		return &journalTransportError{msg: msg, err: err}
	}
	return err
}

func journalGitInDir(dir string) journalGit {
	return func(env []string, input []byte, limit int, args ...string) ([]byte, error) {
		full := append([]string{"-C", dir}, args...)
		return journalGitCommand(env, input, limit, full...)
	}
}

func journalParseJSON(raw []byte) (map[string]any, error) {
	if len(raw) == 0 || len(raw) > journalMaxFileBytes {
		return nil, fmt.Errorf("invalid JSON document")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value map[string]any
	if err := d.Decode(&value); err != nil || value == nil || d.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("invalid JSON document")
	}
	return value, nil
}

func journalSHA256(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func journalCanonicalBytes(v any) ([]byte, error) {
	return stateCodecCanonical(v)
}

func journalRecordID(record map[string]any) (string, error) {
	raw, err := journalCanonicalBytes(record)
	if err != nil {
		return "", err
	}
	return journalSHA256(raw), nil
}

func journalBoundedFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("invalid bundle file")
	}
	if info.Size() <= 0 || info.Size() > journalMaxFileBytes {
		return nil, fmt.Errorf("invalid bundle file size")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("invalid bundle file")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, journalMaxFileBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > journalMaxFileBytes {
		return nil, fmt.Errorf("invalid bundle file size")
	}
	return raw, nil
}

func envMapFromOS() map[string]string {
	m := map[string]string{}
	for _, entry := range os.Environ() {
		k, v, ok := strings.Cut(entry, "=")
		if ok {
			m[k] = v
		}
	}
	return m
}

func envSliceFromMap(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	return out
}

func cloneEnvMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	maps.Copy(out, m)
	return out
}

type journalOrchestrator struct {
	git          journalGit
	env          map[string]string
	cwd          string
	root         string
	stdout       io.Writer
	ghAPI        func(endpoint string) (map[string]any, error)
	verifyDist   func(sealPath, bundleSHA, repo, summary string, repairCDN bool, repairBaseline map[string]string) (map[string]int, error)
	runPublisher func(bundle, root string, env map[string]string) error

	// Optional hooks for unit/fault tests.
	fetchRecordFn      func(tx string) (string, map[string]any, error)
	captureBaselineFn  func(rollingSHA, repo string) (map[string]any, error)
	deliverySnapshotFn func(record map[string]any, bundle, repo string) (map[string]any, error)
	recoveryCheckFn    func(bundle, metadataPath string, env map[string]string) (map[string]any, error)
	completeActiveFn   func(tx, bundle string) (string, error)
	recoverActiveFn    func(tx string) (string, bool, error)
}

func newDefaultJournalOrchestrator() (*journalOrchestrator, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	root := cwd
	if out, err := journalGitCommand(nil, nil, 64*1024, "rev-parse", "--show-toplevel"); err == nil {
		if r := strings.TrimSpace(string(out)); r != "" {
			root = r
		}
	}
	o := &journalOrchestrator{
		git:    journalGitCommand,
		env:    envMapFromOS(),
		cwd:    cwd,
		root:   root,
		stdout: os.Stdout,
	}
	o.ghAPI = defaultGHAPI
	o.verifyDist = defaultVerifyDistribution
	o.runPublisher = defaultRunPublisher
	return o, nil
}

func defaultGHAPI(endpoint string) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "gh", "api", endpoint)
	raw, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("gh api %s failed: %w", endpoint, err)
	}
	return journalParseJSON(raw)
}

func defaultVerifyDistribution(sealPath, bundleSHA, repo, summary string, repairCDN bool, repairBaseline map[string]string) (map[string]int, error) {
	entries, err := deliveryManifest(sealPath, bundleSHA)
	if err != nil {
		return nil, err
	}
	releaseJobs, cdnJobs, err := deliveryJobs(entries, repo)
	if err != nil {
		return nil, err
	}
	if err := deliveryVerify(entries, repo, summary, repairCDN, repairBaseline, deliveryDownload, deliveryPurge, time.Now, time.Sleep); err != nil {
		return nil, err
	}
	return map[string]int{"release": len(releaseJobs), "cdn": len(cdnJobs)}, nil
}

func defaultRunPublisher(bundle, root string, env map[string]string) error {
	cmd := exec.Command("bash", "tools/publish_geosite_release.sh", bundle)
	cmd.Dir = root
	cmd.Env = envSliceFromMap(env)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func (o *journalOrchestrator) gitOut(args ...string) (string, error) {
	raw, err := o.git(nil, nil, journalMaxFileBytes, args...)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func (o *journalOrchestrator) blob(commit, name string) ([]byte, error) {
	return journalBlob(o.git, commit, name)
}

func (o *journalOrchestrator) regularBlob(commit, path string) ([]byte, error) {
	out, err := o.gitOut("ls-tree", commit, "--", path)
	if err != nil {
		return nil, fmt.Errorf("unexpected transaction file type: %s", path)
	}
	expected := regexp.MustCompile(`^100644 blob [0-9a-f]{40}\t` + regexp.QuoteMeta(path) + `$`)
	if !expected.MatchString(out) {
		return nil, fmt.Errorf("unexpected transaction file type: %s", path)
	}
	return o.blob(commit, path)
}

func (o *journalOrchestrator) parentIs(commit, parent string) error {
	out, err := o.gitOut("rev-list", "--parents", "-n", "1", commit)
	if err != nil {
		return fmt.Errorf("target commit does not descend directly from expected source")
	}
	fields := strings.Fields(out)
	if len(fields) != 2 || fields[0] != commit || fields[1] != parent {
		return fmt.Errorf("target commit does not descend directly from expected source")
	}
	return nil
}

func journalDecodeState(raw []byte) (map[string]any, error) {
	parsed, err := journalParseIndentedJSON(raw)
	if err != nil {
		return nil, err
	}
	if parsed["schema_version"] == json.Number("3") {
		return stateCodecDecode(parsed)
	}
	return parsed, nil
}

// Historical promotion receipts were written with JSON indentation. Preserve
// their bytes for digest checks, while requiring canonical tokens and key order.
func journalParseReceipt(raw []byte) (map[string]any, error) {
	return journalParseIndentedJSON(raw)
}

func journalParseIndentedJSON(raw []byte) (map[string]any, error) {
	if len(raw) == 0 || len(raw) > stateCodecMax {
		return nil, fmt.Errorf("invalid receipt size")
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return nil, fmt.Errorf("invalid receipt JSON")
	}
	return stateCodecParse(append(compact.Bytes(), '\n'))
}

func (o *journalOrchestrator) reconcileReceipts(baseMain string, state map[string]any) (map[string]any, error) {
	out, err := o.gitOut("ls-tree", "-r", "--name-only", baseMain, "--", journalReceiptDir)
	if err != nil {
		return nil, fmt.Errorf("list promotion receipts: %w", err)
	}
	rows := []any{}
	for _, p := range strings.Split(out, "\n") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		raw, err := o.regularBlob(baseMain, p)
		if err != nil {
			return nil, err
		}
		receipt, err := journalParseReceipt(raw)
		if err != nil {
			return nil, err
		}
		commitOut, err := o.gitOut("log", "-n", "1", "--format=%H", baseMain, "--", p)
		if err != nil || !officialOID.MatchString(commitOut) {
			return nil, fmt.Errorf("unable to resolve receipt commit for %s", p)
		}
		rows = append(rows, map[string]any{"path": p, "commit": commitOut, "receipt": receipt})
	}
	res, err := journalReceiptHistory(map[string]any{"state": state, "receipts": rows})
	if err != nil {
		return nil, err
	}
	obj := journalObject(res)
	if obj == nil {
		return nil, fmt.Errorf("invalid receipt history result")
	}
	if u := journalObject(obj["usage"]); u != nil {
		return u, nil
	}
	if um, ok := obj["usage"].(map[string]map[string]int); ok {
		return journalUsageNumbers(um), nil
	}
	return nil, fmt.Errorf("invalid receipt history usage")
}

func journalMutationPaths(receipt map[string]any) ([]string, error) {
	paths := []string{journalLocal, journalApproved}
	hasUnreg, hasParkingOrRec := false, false
	for _, key := range []string{"promotions", "exclusions"} {
		ops, ok := receipt[key].([]any)
		if !ok {
			return nil, fmt.Errorf("invalid promotion operations")
		}
		for _, v := range ops {
			op := journalObject(v)
			if op == nil {
				return nil, fmt.Errorf("invalid promotion operation")
			}
			kind := journalString(op["kind"])
			if key == "promotions" && kind == journalRecoveryKind {
				hasParkingOrRec = true
			} else if key == "exclusions" {
				if kind == journalParkingKind {
					hasParkingOrRec = true
				} else if kind == "" {
					hasUnreg = true
				}
			}
		}
	}
	if hasUnreg {
		paths = append(paths, journalUnregistered, journalFullLosses)
	}
	if hasParkingOrRec {
		paths = append(paths, journalRegistry)
	}
	return paths, nil
}

func (o *journalOrchestrator) validateTransitionEvidence(state, receipt, record map[string]any) error {
	exclusions, ok := receipt["exclusions"].([]any)
	if !ok {
		return fmt.Errorf("invalid promotion operations")
	}
	promotions, ok := receipt["promotions"].([]any)
	if !ok {
		return fmt.Errorf("invalid promotion operations")
	}
	cycle := journalString(receipt["cycle_key"])
	base := journalString(receipt["base_main"])
	if record != nil {
		cycle = journalString(record["cycle"])
		base = journalString(record["base_main"])
	}
	domains := journalObject(state["domains"])
	recObs := journalObject(state["recovery_observations"])
	recApplied := journalObject(state["recovery_applied"])

	// Validate parking recovery promotions.
	for _, rawOp := range promotions {
		op := journalObject(rawOp)
		if op == nil {
			return fmt.Errorf("invalid promotion operation")
		}
		kind := journalString(op["kind"])
		if kind == "" {
			if _, hasEv := op["recovery_event"]; hasEv {
				return fmt.Errorf("unrecognized promotion operation")
			}
			if _, hasDec := op["decision"]; hasDec {
				return fmt.Errorf("unrecognized promotion operation")
			}
			continue
		}
		if kind != journalRecoveryKind {
			return fmt.Errorf("unrecognized promotion operation")
		}
		if !journalExactFields(op, "kind", "host", "rule", "operation_id", "state_row_sha256",
			"recovery_state_sha256", "registry_entry_sha256", "cycles", "reasons", "recovery_event") {
			return fmt.Errorf("invalid recovery operation schema")
		}
		host := journalString(op["host"])
		opID := journalString(op["operation_id"])
		row := journalObject(domains[host])
		obs := journalObject(recObs[host])
		cycles, okCycles := op["cycles"].([]any)
		reasons, okReasons := op["reasons"].([]any)
		event := journalObject(op["recovery_event"])
		if !vpnValidHost(host) || op["rule"] != "full:"+host || row == nil || obs == nil ||
			journalString(row["quarantine_status"]) != "excluded" || row["parking_shadow_only"] != false ||
			journalString(row["rule_type"]) != "full:" || journalString(row["retirement_operation_id"]) != opID ||
			(recApplied != nil && recApplied[opID] != nil) ||
			!okCycles || len(cycles) != 2 || !okReasons || len(reasons) == 0 || event == nil {
			return fmt.Errorf("missing current recovery proof")
		}
		rowDigest, err := journalLogicalDigest(row)
		obsDigest, err2 := journalLogicalDigest(obs)
		if err != nil || err2 != nil || rowDigest != journalString(op["state_row_sha256"]) ||
			obsDigest != journalString(op["recovery_state_sha256"]) ||
			journalString(obs["status"]) != "ready_for_recovery" || journalString(obs["operation_id"]) != opID ||
			journalString(obs["last_cycle"]) != cycle || !reflect.DeepEqual(obs["receipts"], op["cycles"]) {
			return fmt.Errorf("missing current recovery proof")
		}
		lastCycle := journalObject(cycles[len(cycles)-1])
		if lastCycle == nil || journalString(lastCycle["cycle_key"]) != cycle ||
			(base != "" && journalString(lastCycle["source_sha"]) != base) {
			return fmt.Errorf("missing current recovery proof")
		}
		evOK, err := journalLifecycleRequest("evidence-recovery", map[string]any{
			"host": host, "cycles": cycles, "public_ips": journalCollectCyclePublicIPs(cycles),
		})
		if err != nil || evOK != true {
			return fmt.Errorf("missing current recovery proof")
		}
		evPayload := map[string]any{"cycles": cycles, "reasons": reasons}
		evHash, err := journalLogicalDigest(evPayload)
		if err != nil {
			return err
		}
		expectedEv := map[string]any{"operation_id": opID, "restored_on": cycle, "evidence_sha256": evHash}
		recID, err := journalLogicalDigest(expectedEv)
		if err != nil {
			return err
		}
		expectedEv["recovery_id"] = recID
		if !reflect.DeepEqual(event, expectedEv) {
			return fmt.Errorf("recovery event identity mismatch")
		}
	}

	// Validate parking retirement exclusions.
	for _, rawOp := range exclusions {
		op := journalObject(rawOp)
		if op == nil {
			return fmt.Errorf("invalid promotion operation")
		}
		kind := journalString(op["kind"])
		if kind == "" {
			if _, hasReg := op["registry_entry"]; hasReg {
				return fmt.Errorf("unrecognized or shadow-only exclusion operation")
			}
			if _, hasDec := op["decision"]; hasDec {
				return fmt.Errorf("unrecognized or shadow-only exclusion operation")
			}
			continue
		}
		if kind != journalParkingKind {
			return fmt.Errorf("unrecognized or shadow-only exclusion operation")
		}
		host := journalString(op["host"])
		row := journalObject(domains[host])
		if row == nil || !journalExactFields(op, "kind", "host", "rule", "state_row_sha256", "cycles", "scope", "registry_entry") ||
			journalString(op["rule"]) != "full:"+host || journalString(row["rule_type"]) != "full:" ||
			journalString(row["quarantine_status"]) != "ready_for_parked_exclusion" ||
			row["parking_shadow_only"] != true || !journalAdmissionPublished(row) ||
			journalString(row["cycle_key"]) != cycle {
			return fmt.Errorf("parking operation missing current source-bound State proof")
		}
		rowDigest, err := journalLogicalDigest(row)
		if err != nil || rowDigest != journalString(op["state_row_sha256"]) ||
			!reflect.DeepEqual(op["cycles"], row["parking_receipts"]) ||
			!reflect.DeepEqual(op["scope"], row["parking_scope"]) {
			return fmt.Errorf("parking operation missing current source-bound State proof")
		}
		cycles, ok := op["cycles"].([]any)
		if !ok || len(cycles) == 0 {
			return fmt.Errorf("parking operation missing current source-bound State proof")
		}
		lastCycle := journalObject(cycles[len(cycles)-1])
		if lastCycle == nil || (base != "" && journalString(lastCycle["source_sha"]) != base) {
			return fmt.Errorf("parking operation missing current source-bound State proof")
		}
		regBytes, err := o.regularBlob(base, journalParkingReg)
		if err != nil {
			return fmt.Errorf("parking operation missing immutable registry: %w", err)
		}
		tmpReg, err := os.CreateTemp("", "parking-reg-*.json")
		if err != nil {
			return fmt.Errorf("create parking registry: %w", err)
		}
		regPath := tmpReg.Name()
		if _, err := tmpReg.Write(regBytes); err != nil {
			tmpReg.Close()
			os.Remove(regPath)
			return fmt.Errorf("write parking registry: %w", err)
		}
		if err := tmpReg.Close(); err != nil {
			os.Remove(regPath)
			return fmt.Errorf("close parking registry: %w", err)
		}
		pubIPs := journalCollectCyclePublicIPs(cycles)
		evOK, err := journalLifecycleRequest("evidence-parking", map[string]any{
			"cycles": cycles, "registry": regPath, "row": row, "public_ips": pubIPs, "current": true,
		})
		os.Remove(regPath)
		if err != nil || evOK != true {
			return fmt.Errorf("parking operation missing current source-bound State proof")
		}
	}
	return nil
}

func (o *journalOrchestrator) validateExactTransition(record, receipt map[string]any, receiptPath string) error {
	base := journalString(record["base_main"])
	mainCommit := journalString(record["target_main"])
	baseState := journalString(record["base_state"])
	targetState := journalString(record["target_state"])

	beforeRaw, err := o.regularBlob(baseState, journalStatePath)
	if err != nil {
		return err
	}
	before, err := journalDecodeState(beforeRaw)
	if err != nil {
		return err
	}
	afterRaw, err := o.regularBlob(targetState, journalStatePath)
	if err != nil {
		return err
	}
	after, err := journalDecodeState(afterRaw)
	if err != nil {
		return err
	}
	usageMap, err := o.reconcileReceipts(base, before)
	if err != nil {
		return err
	}
	cycle := journalString(record["cycle"])
	actualUsage := map[string]any{"promotions": json.Number("0"), "exclusions": json.Number("0")}
	if u := journalObject(usageMap[cycle]); u != nil {
		actualUsage = u
	}

	stamps := map[string]any{}
	afterDomains := journalObject(after["domains"])
	afterRec := journalObject(after["recovery_applied"])
	for _, key := range []string{"promotions", "exclusions"} {
		ops, ok := receipt[key].([]any)
		if !ok {
			return fmt.Errorf("invalid promotion operations")
		}
		for _, rawOp := range ops {
			op := journalObject(rawOp)
			host, okHost := op["host"].(string)
			if op == nil || !okHost {
				return fmt.Errorf("invalid promotion operation")
			}
			var applied map[string]any
			if key == "promotions" && journalString(op["kind"]) == journalRecoveryKind {
				applied = journalObject(afterRec[journalString(op["operation_id"])])
			} else {
				applied = journalObject(afterDomains[host])
			}
			if applied != nil {
				stamps[host] = applied["applied_at"]
			} else {
				stamps[host] = nil
			}
		}
	}

	if err := o.validateTransitionEvidence(before, receipt, record); err != nil {
		return err
	}
	expected, err := journalReceiptTransition(map[string]any{
		"state": before, "receipt": receipt, "commit": mainCommit,
		"stamps": stamps, "record": record, "usage": actualUsage,
	})
	if err != nil {
		return err
	}
	expectedCanon, err := journalCanonicalBytes(expected)
	if err != nil {
		return err
	}
	afterCanon, err := journalCanonicalBytes(after)
	if err != nil {
		return err
	}
	if !bytes.Equal(expectedCanon, afterCanon) {
		return fmt.Errorf("target State contains unreceipted changes")
	}

	existing, err := o.gitOut("ls-tree", base, "--", receiptPath)
	if err != nil {
		return fmt.Errorf("check existing promotion receipt: %w", err)
	}
	if existing != "" {
		return fmt.Errorf("promotion receipt already exists")
	}
	if _, err := o.regularBlob(mainCommit, receiptPath); err != nil {
		return err
	}

	paths, err := journalMutationPaths(receipt)
	if err != nil {
		return err
	}
	diffOut, err := o.gitOut("diff", "--name-only", base, mainCommit)
	if err != nil {
		return err
	}
	allowed := map[string]bool{receiptPath: true}
	for _, p := range paths {
		allowed[p] = true
	}
	sawReceipt := false
	for _, line := range strings.Split(diffOut, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if line == receiptPath {
			sawReceipt = true
		}
		if !allowed[line] {
			return fmt.Errorf("target main changes unexpected files")
		}
	}
	if !sawReceipt {
		return fmt.Errorf("target main changes unexpected files")
	}

	files := map[string]any{}
	for _, p := range paths {
		raw, err := o.regularBlob(base, p)
		if err != nil {
			return err
		}
		files[p] = string(raw)
	}
	mutReq := map[string]any{"receipt": receipt, "files": files}
	if regRaw, hasReg := files[journalRegistry].(string); hasReg {
		regObj, rErr := journalParseJSON([]byte(regRaw))
		if rErr != nil {
			return fmt.Errorf("invalid retirement registry schema")
		}
		mutReq["registry"] = regObj
	}
	mutated, err := journalReceiptMutation(mutReq)
	if err != nil {
		return err
	}
	mutMap, ok := mutated.(map[string]string)
	if !ok {
		return fmt.Errorf("invalid receipt mutation output")
	}
	for _, p := range paths {
		actualBytes, err := o.regularBlob(mainCommit, p)
		if err != nil {
			return err
		}
		if string(actualBytes) != mutMap[p] {
			return fmt.Errorf("target main differs from receipted edits: %s", p)
		}
	}
	return nil
}

func (o *journalOrchestrator) validateTargets(record map[string]any) error {
	for _, key := range []string{"base_main", "base_state", "target_main", "target_state"} {
		if !officialOID.MatchString(journalString(record[key])) {
			return fmt.Errorf("invalid transaction identity")
		}
	}
	for _, key := range []string{"bundle_sha256", "dat_sha256", "rolling_sha256", "floor_sha256", "receipt_sha256"} {
		if !liveSHA.MatchString(journalString(record[key])) {
			return fmt.Errorf("invalid transaction identity")
		}
	}
	if err := o.parentIs(journalString(record["target_main"]), journalString(record["base_main"])); err != nil {
		return err
	}
	if err := o.parentIs(journalString(record["target_state"]), journalString(record["base_state"])); err != nil {
		return err
	}
	stateDiff, err := o.gitOut("diff", "--name-only", journalString(record["base_state"]), journalString(record["target_state"]))
	if err != nil || stateDiff != journalStatePath {
		return fmt.Errorf("target state changes unexpected files")
	}
	receiptPath := journalReceiptDir + "/" + journalString(record["base_state"]) + ".json"
	mainDiff, err := o.gitOut("diff", "--name-only", journalString(record["base_main"]), journalString(record["target_main"]))
	if err != nil || !slices.Contains(strings.Split(mainDiff, "\n"), receiptPath) {
		return fmt.Errorf("missing target main receipt")
	}
	rawReceipt, err := o.blob(journalString(record["target_main"]), receiptPath)
	if err != nil {
		return err
	}
	if journalSHA256(rawReceipt) != journalString(record["receipt_sha256"]) {
		return fmt.Errorf("promotion receipt hash mismatch")
	}
	receipt, err := journalParseReceipt(rawReceipt)
	if err != nil {
		return err
	}
	targetStateRaw, err := o.blob(journalString(record["target_state"]), journalStatePath)
	if err != nil {
		return err
	}
	targetState, err := journalDecodeState(targetStateRaw)
	if err != nil {
		return err
	}
	if _, err := journalReceiptTarget(map[string]any{"record": record, "receipt": receipt, "state": targetState}); err != nil {
		return err
	}
	if journalVersion(record["schema_version"], "2") {
		if err := o.validateExactTransition(record, receipt, receiptPath); err != nil {
			return err
		}
	}
	return nil
}

func (o *journalOrchestrator) validateDescriptor(record map[string]any) error {
	if err := journalDescriptor(record); err != nil {
		return err
	}
	return o.validateTargets(record)
}

func (o *journalOrchestrator) verifyBundle(dir string, record map[string]any) error {
	_, err := journalDirectoryBundle(dir, record)
	return err
}

func (o *journalOrchestrator) readRecord(commit, tx, destination string) (map[string]any, error) {
	if !officialOID.MatchString(commit) || !liveSHA.MatchString(tx) {
		return nil, fmt.Errorf("invalid transaction identity")
	}
	raw, err := o.blob(commit, "transaction.json")
	if err != nil {
		return nil, err
	}
	record, err := stateCodecParse(raw)
	if err != nil {
		return nil, err
	}
	canon, err := journalCanonicalBytes(record)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canon, raw) || journalSHA256(canon) != tx {
		return nil, fmt.Errorf("journal descriptor identity mismatch")
	}
	if err := o.validateDescriptor(record); err != nil {
		return nil, err
	}
	assets, err := journalReadObjects(o.git, record, commit, tx)
	if err != nil {
		return nil, err
	}
	if destination != "" {
		if err := journalRestore(assets, destination); err != nil {
			return nil, err
		}
	}
	return record, nil
}

func (o *journalOrchestrator) remoteSHA(ref string) (string, bool, error) {
	v, err := journalRemoteRead(o.git, ref)
	if err != nil {
		return "", false, wrapJournalRemoteErr(err)
	}
	if v == nil {
		return "", false, nil
	}
	return journalString(v), true, nil
}

func (o *journalOrchestrator) remoteFetch(ref string) error {
	_, err := journalRemoteRequest("remote-fetch", map[string]any{"ref": ref}, o.git)
	return wrapJournalRemoteErr(err)
}

func (o *journalOrchestrator) observe(record map[string]any, getRef func(string) (any, error)) (string, error) {
	if getRef != nil {
		m, err := getRef(journalMainRef)
		if err != nil {
			return "", err
		}
		s, err := getRef(journalStateRef)
		if err != nil {
			return "", err
		}
		return journalRemotePhase(record, m, s)
	}
	res, err := journalRemoteRequest("remote-observe", map[string]any{"record": record}, o.git)
	if err != nil {
		return "", wrapJournalRemoteErr(err)
	}
	return journalString(res), nil
}

func (o *journalOrchestrator) fetchRecord(tx string) (string, map[string]any, error) {
	if o.fetchRecordFn != nil {
		return o.fetchRecordFn(tx)
	}
	if !liveSHA.MatchString(tx) {
		return "", nil, fmt.Errorf("invalid transaction identity")
	}
	ref := journalTransactionPrefix + tx
	commit, ok, err := o.remoteSHA(ref)
	if err != nil {
		return "", nil, err
	}
	if !ok {
		return "", nil, fmt.Errorf("transaction journal missing")
	}
	if err := o.remoteFetch(ref); err != nil {
		return "", nil, err
	}
	after, ok, err := o.remoteSHA(ref)
	if err != nil {
		return "", nil, err
	}
	if !ok || after != commit {
		return "", nil, fmt.Errorf("journal ref moved during fetch")
	}
	record, err := o.readRecord(commit, tx, "")
	if err != nil {
		return "", nil, err
	}
	return commit, record, nil
}

func (o *journalOrchestrator) requireIdle() error {
	_, ok, err := o.remoteSHA(journalActiveRef)
	if err != nil {
		return err
	}
	if ok {
		return fmt.Errorf("unfinished promotion transaction; production writes blocked")
	}
	return nil
}

func (o *journalOrchestrator) readActive() (string, string, map[string]any, error) {
	commit, ok, err := o.remoteSHA(journalActiveRef)
	if err != nil {
		return "", "", nil, err
	}
	if !ok {
		return "", "", nil, fmt.Errorf("no active promotion transaction")
	}
	if err := o.remoteFetch(journalActiveRef); err != nil {
		return "", "", nil, err
	}
	after, ok, err := o.remoteSHA(journalActiveRef)
	if err != nil {
		return "", "", nil, err
	}
	if !ok || after != commit {
		return "", "", nil, fmt.Errorf("active journal moved during fetch")
	}
	raw, err := o.blob(commit, "transaction.json")
	if err != nil {
		return "", "", nil, err
	}
	record, err := stateCodecParse(raw)
	if err != nil {
		return "", "", nil, err
	}
	tx, err := journalRecordID(record)
	if err != nil {
		return "", "", nil, err
	}
	txCommit, ok, err := o.remoteSHA(journalTransactionPrefix + tx)
	if err != nil {
		return "", "", nil, err
	}
	if !ok || txCommit != commit {
		return "", "", nil, fmt.Errorf("active journal has no matching immutable record")
	}
	verified, err := o.readRecord(commit, tx, "")
	if err != nil {
		return "", "", nil, err
	}
	finalCommit, ok, err := o.remoteSHA(journalActiveRef)
	if err != nil {
		return "", "", nil, err
	}
	if !ok || finalCommit != commit {
		return "", "", nil, fmt.Errorf("active journal moved during verification")
	}
	return tx, commit, verified, nil
}

func journalCanonicalEqual(a, b any) bool {
	ca, err1 := journalCanonicalBytes(a)
	cb, err2 := journalCanonicalBytes(b)
	return err1 == nil && err2 == nil && bytes.Equal(ca, cb)
}

func (o *journalOrchestrator) persistPrepared(record map[string]any, bundle string, activate bool) (string, string, error) {
	ev := journalString(record["event"])
	if o.env["GITHUB_REF"] != journalMainRef || (ev != "schedule" && ev != "workflow_dispatch") ||
		journalString(record["base_main"]) != o.env["GITHUB_SHA"] ||
		ev != o.env["GITHUB_EVENT_NAME"] ||
		journalString(record["run_id"]) != o.env["GITHUB_RUN_ID"] ||
		journalString(record["run_attempt"]) != o.env["GITHUB_RUN_ATTEMPT"] {
		return "", "", fmt.Errorf("journal write requires trusted current main invocation")
	}
	if err := o.validateDescriptor(record); err != nil {
		return "", "", err
	}
	if err := o.verifyBundle(bundle, record); err != nil {
		return "", "", err
	}
	tx, err := journalRecordID(record)
	if err != nil {
		return "", "", err
	}
	ref := journalTransactionPrefix + tx
	_, exists, err := o.remoteSHA(ref)
	if err != nil {
		return "", "", err
	}
	if exists {
		commit, saved, err := o.fetchRecord(tx)
		if err != nil {
			return "", "", err
		}
		if !journalCanonicalEqual(saved, record) {
			return "", "", fmt.Errorf("conflicting journal record")
		}
		if activate {
			activeCommit, ok, err := o.remoteSHA(journalActiveRef)
			if err != nil {
				return "", "", err
			}
			phase, err := o.observe(record, nil)
			if err != nil {
				return "", "", err
			}
			if !ok || activeCommit != commit || phase != "PREPARED" {
				return "", "", fmt.Errorf("existing journal is not the active prepared transaction")
			}
		}
		return tx, commit, nil
	}
	if activate {
		if err := o.requireIdle(); err != nil {
			return "", "", err
		}
	}
	phase, err := o.observe(record, nil)
	if err != nil {
		return "", "", err
	}
	if phase != "PREPARED" {
		return "", "", fmt.Errorf("source refs moved before journaling")
	}
	commitAny, err := journalObjectRequest("object-prepare", map[string]any{
		"record": record, "tx": tx, "directory": bundle,
	}, o.git)
	if err != nil {
		return "", "", err
	}
	commit := journalString(commitAny)
	savedLocal, err := o.readRecord(commit, tx, "")
	if err != nil || !journalCanonicalEqual(savedLocal, record) {
		return "", "", fmt.Errorf("local journal verification failed")
	}
	phase, err = o.observe(record, nil)
	if err != nil {
		return "", "", err
	}
	if phase != "PREPARED" {
		return "", "", fmt.Errorf("source refs moved before journal push")
	}
	if journalVersion(record["schema_version"], "2") {
		baseline, err := o.captureBaseline(journalString(record["rolling_sha256"]), "")
		if err != nil {
			return "", "", err
		}
		if !journalCanonicalEqual(baseline, record["release_baseline"]) {
			return "", "", fmt.Errorf("release changed before journal push")
		}
	}
	if _, err := journalRemoteRequest("remote-prepare", map[string]any{
		"record": record, "tx": tx, "commit": commit, "activate": activate,
	}, o.git); err != nil {
		return "", "", wrapJournalRemoteErr(err)
	}
	confirmed, saved, err := o.fetchRecord(tx)
	if err != nil {
		return "", "", err
	}
	if confirmed != commit || !journalCanonicalEqual(saved, record) {
		return "", "", fmt.Errorf("journal push not confirmed")
	}
	if activate {
		activeCommit, ok, err := o.remoteSHA(journalActiveRef)
		if err != nil {
			return "", "", err
		}
		if !ok || activeCommit != commit {
			return "", "", fmt.Errorf("active journal push not confirmed")
		}
	}
	return tx, commit, nil
}

func (o *journalOrchestrator) applyActive(tx string) (string, string, error) {
	if !liveSHA.MatchString(tx) {
		return "", "", fmt.Errorf("invalid transaction identity")
	}
	activeTx, commit, record, err := o.readActive()
	if err != nil {
		return "", "", err
	}
	if activeTx != tx {
		return "", "", fmt.Errorf("another promotion transaction is active")
	}
	if o.env["GITHUB_REF"] != journalMainRef ||
		journalString(record["base_main"]) != o.env["GITHUB_SHA"] ||
		journalString(record["event"]) != o.env["GITHUB_EVENT_NAME"] ||
		journalString(record["run_id"]) != o.env["GITHUB_RUN_ID"] ||
		journalString(record["run_attempt"]) != o.env["GITHUB_RUN_ATTEMPT"] {
		return "", "", fmt.Errorf("apply requires the exact trusted initiating run")
	}
	return o.commitPrepared(commit, record)
}

func (o *journalOrchestrator) commitPrepared(commit string, record map[string]any) (string, string, error) {
	phase, err := o.observe(record, nil)
	if err != nil {
		return "", "", err
	}
	if phase != "PREPARED" {
		return "", "", fmt.Errorf("production refs no longer match prepared transaction")
	}
	activeCommit, ok, err := o.remoteSHA(journalActiveRef)
	if err != nil {
		return "", "", err
	}
	if !ok || activeCommit != commit {
		return "", "", fmt.Errorf("active journal changed before apply")
	}
	tx, err := journalRecordID(record)
	if err != nil {
		return "", "", err
	}
	if _, err := journalRemoteRequest("remote-apply", map[string]any{
		"record": record, "tx": tx, "commit": commit,
	}, o.git); err != nil {
		return "", "", wrapJournalRemoteErr(err)
	}
	phase, err = o.observe(record, nil)
	if err != nil {
		return "", "", err
	}
	activeCommit, ok, err = o.remoteSHA(journalActiveRef)
	if err != nil {
		return "", "", err
	}
	if phase != "BOTH_COMMITTED_UNVERIFIED" || !ok || activeCommit != commit {
		return "", "", fmt.Errorf("atomic promotion not confirmed")
	}
	return journalString(record["target_main"]), journalString(record["target_state"]), nil
}

func (o *journalOrchestrator) recoveryContext(tx string, record map[string]any, env map[string]string, prepared bool) (bool, error) {
	if env["GEOSITE_RECOVERY_MODE"] != "true" {
		return false, nil
	}
	eventName := env["GITHUB_EVENT_NAME"]
	expectedSHA := journalString(record["target_main"])
	if prepared {
		expectedSHA = journalString(record["base_main"])
	}
	if env["GITHUB_REF"] != journalMainRef || (eventName != "workflow_dispatch" && eventName != "schedule") ||
		env["GITHUB_SHA"] != expectedSHA || !journalVersion(record["schema_version"], "2") {
		return false, fmt.Errorf("recovery requires exact main dispatch or schedule and v2 journal")
	}
	if !journalPosInt.MatchString(env["GITHUB_RUN_ID"]) || !journalPosInt.MatchString(env["GITHUB_RUN_ATTEMPT"]) {
		return false, fmt.Errorf("invalid transaction identity")
	}
	raw, err := journalBoundedFile(env["GITHUB_EVENT_PATH"])
	if err != nil {
		return false, err
	}
	event, err := journalParseJSON(raw)
	if err != nil {
		return false, fmt.Errorf("invalid recovery event")
	}
	if eventName == "schedule" {
		sched, okSched := event["schedule"].(string)
		inputs := event["inputs"]
		hasInputs := false
		if m, ok := inputs.(map[string]any); ok && len(m) > 0 {
			hasInputs = true
		} else if inputs != nil {
			if _, ok := inputs.(map[string]any); !ok {
				hasInputs = true
			}
		}
		if env["GEOSITE_SCHEDULE_RECOVERY"] != "true" || env["RECOVERY_TRANSACTION_ID"] != tx ||
			!okSched || sched == "" || hasInputs {
			return false, fmt.Errorf("exclusive scheduled recovery required")
		}
	} else {
		inputs := map[string]any{}
		if rawInputs, exists := event["inputs"]; exists {
			m, ok := rawInputs.(map[string]any)
			if !ok {
				return false, fmt.Errorf("explicit exclusive recovery dispatch required")
			}
			inputs = m
		}
		if journalString(inputs["recovery_transaction"]) != tx {
			return false, fmt.Errorf("explicit exclusive recovery dispatch required")
		}
		for _, k := range []string{"full_weekly_run", "promotion_publish_only"} {
			v, exists := inputs[k]
			if !exists {
				continue
			}
			if v != false && v != "false" {
				return false, fmt.Errorf("explicit exclusive recovery dispatch required")
			}
		}
	}
	return true, nil
}

func (o *journalOrchestrator) authorizePublication(bundle string, env map[string]string) (string, string, map[string]any, bool, error) {
	if env == nil {
		env = o.env
	}
	tx, hasTx := env["GEOSITE_PROMOTION_TRANSACTION"]
	if !hasTx {
		if env["GEOSITE_RECOVERY_MODE"] == "true" {
			return "", "", nil, false, fmt.Errorf("recovery requires transaction ID")
		}
		if err := o.requireIdle(); err != nil {
			return "", "", nil, false, err
		}
		return "", "", nil, false, nil
	}
	if !liveSHA.MatchString(tx) {
		return "", "", nil, false, fmt.Errorf("invalid transaction identity")
	}
	activeTx, commit, record, err := o.readActive()
	if err != nil {
		return "", "", nil, false, err
	}
	if activeTx != tx || env["GITHUB_REF"] != journalMainRef || env["GEOSITE_ROLLING_ONLY"] != "true" ||
		env["GITHUB_SHA"] != journalString(record["target_main"]) ||
		env["BUNDLE_SHA"] != journalString(record["bundle_sha256"]) ||
		env["CANDIDATE_SHA"] != journalString(record["dat_sha256"]) ||
		env["ROLLING_SHA"] != journalString(record["rolling_sha256"]) {
		return "", "", nil, false, fmt.Errorf("publication identity mismatch")
	}
	recovering, err := o.recoveryContext(tx, record, env, false)
	if err != nil {
		return "", "", nil, false, err
	}
	if !recovering {
		if env["GITHUB_EVENT_NAME"] != journalString(record["event"]) ||
			env["GITHUB_RUN_ID"] != journalString(record["run_id"]) ||
			env["GITHUB_RUN_ATTEMPT"] != journalString(record["run_attempt"]) {
			return "", "", nil, false, fmt.Errorf("publication identity mismatch")
		}
	}
	phase, err := o.observe(record, nil)
	if err != nil {
		return "", "", nil, false, err
	}
	if phase != "BOTH_COMMITTED_UNVERIFIED" {
		return "", "", nil, false, fmt.Errorf("publication requires both exact target refs")
	}
	if err := o.verifyBundle(bundle, record); err != nil {
		return "", "", nil, false, err
	}
	activeCommit, ok, err := o.remoteSHA(journalActiveRef)
	if err != nil {
		return "", "", nil, false, err
	}
	if !ok || activeCommit != commit {
		return "", "", nil, false, fmt.Errorf("active journal changed")
	}
	return tx, commit, record, true, nil
}

func journalManifestMap(bundle, expectedSHA string) (map[string]string, error) {
	entries, err := deliveryManifest(filepath.Join(bundle, journalSealName), expectedSHA)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(entries))
	for _, e := range entries {
		out[e.Name] = e.SHA
	}
	return out, nil
}

func journalStringMapToAny(m map[string]string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (o *journalOrchestrator) deliverySnapshot(record map[string]any, bundle, repo string) (map[string]any, error) {
	if o.deliverySnapshotFn != nil {
		return o.deliverySnapshotFn(record, bundle, repo)
	}
	if !journalRepoPattern.MatchString(repo) {
		return nil, fmt.Errorf("invalid repository")
	}
	tagCommit, ok, err := o.remoteSHA(journalRollingRef)
	if err != nil {
		return nil, err
	}
	if !ok || tagCommit != journalString(record["target_main"]) {
		return nil, fmt.Errorf("rolling tag mismatch")
	}
	rawCommit, ok, err := o.remoteSHA(journalReleaseRef)
	if err != nil {
		return nil, err
	}
	if !ok || !officialOID.MatchString(rawCommit) {
		return nil, fmt.Errorf("invalid transaction identity")
	}
	entries, err := journalManifestMap(bundle, journalString(record["bundle_sha256"]))
	if err != nil {
		return nil, err
	}
	latest, err := o.ghAPI("repos/" + repo + "/releases/latest")
	if err != nil {
		return nil, err
	}
	if _, err := journalReleaseRequest("snapshot", map[string]any{
		"record": record, "candidate": journalStringMapToAny(entries), "metadata": latest,
	}); err != nil {
		return nil, err
	}
	if err := o.remoteFetch(journalReleaseRef); err != nil {
		return nil, err
	}
	afterRaw, ok, err := o.remoteSHA(journalReleaseRef)
	if err != nil {
		return nil, err
	}
	if !ok || afterRaw != rawCommit {
		return nil, fmt.Errorf("release branch moved")
	}
	if err := journalRawObjects(o.git, rawCommit, entries, "delivery"); err != nil {
		return nil, err
	}
	return map[string]any{
		"release_id":     latest["id"],
		"release_commit": rawCommit,
		"tag_commit":     journalString(record["target_main"]),
	}, nil
}

func (o *journalOrchestrator) completeActive(tx, bundle string) (string, error) {
	if o.completeActiveFn != nil {
		return o.completeActiveFn(tx, bundle)
	}
	activeTx, commit, record, err := o.readActive()
	if err != nil {
		return "", err
	}
	if activeTx != tx {
		return "", fmt.Errorf("completion transaction identity mismatch")
	}
	recovering, err := o.recoveryContext(tx, record, o.env, false)
	if err != nil {
		return "", err
	}
	if !recovering && o.env["GITHUB_SHA"] != journalString(record["base_main"]) {
		return "", fmt.Errorf("completion requires the initiating run")
	}
	env := cloneEnvMap(o.env)
	env["GITHUB_SHA"] = journalString(record["target_main"])
	env["GEOSITE_PROMOTION_TRANSACTION"] = tx
	env["GEOSITE_ROLLING_ONLY"] = "true"
	env["BUNDLE_SHA"] = journalString(record["bundle_sha256"])
	env["CANDIDATE_SHA"] = journalString(record["dat_sha256"])
	env["ROLLING_SHA"] = journalString(record["rolling_sha256"])

	aTx, aCommit, aRec, aOK, err := o.authorizePublication(bundle, env)
	if err != nil {
		return "", err
	}
	if !aOK || aTx != tx || aCommit != commit || !journalCanonicalEqual(aRec, record) {
		return "", fmt.Errorf("completion identity changed")
	}
	repo := o.env["GITHUB_REPOSITORY"]
	before, err := o.deliverySnapshot(record, bundle, repo)
	if err != nil {
		return "", err
	}
	if journalVersion(record["schema_version"], "2") {
		base := journalObject(record["release_baseline"])
		if !journalCanonicalEqual(before["release_id"], base["release_id"]) {
			return "", fmt.Errorf("completion release ID changed")
		}
	}
	proactiveRepair := journalVersion(record["schema_version"], "2") && !recovering
	var repairBaseline map[string]string
	if proactiveRepair {
		base := journalObject(record["release_baseline"])
		repairBaseline, err = journalInventory(base["assets"])
		if err != nil {
			return "", err
		}
	}
	counts, err := o.verifyDist(filepath.Join(bundle, journalSealName), journalString(record["bundle_sha256"]),
		repo, o.env["GITHUB_STEP_SUMMARY"], recovering || proactiveRepair, repairBaseline)
	if err != nil {
		return "", err
	}
	if counts["release"] != 43 || counts["cdn"] != 38 {
		return "", fmt.Errorf("incomplete delivery verification")
	}
	afterSnap, err := o.deliverySnapshot(record, bundle, repo)
	if err != nil {
		return "", err
	}
	if !journalCanonicalEqual(afterSnap, before) {
		return "", fmt.Errorf("delivery refs or metadata changed")
	}
	aTx2, aCommit2, aRec2, aOK2, err := o.authorizePublication(bundle, env)
	if err != nil {
		return "", err
	}
	if !aOK2 || aTx2 != tx || aCommit2 != commit || !journalCanonicalEqual(aRec2, record) {
		return "", fmt.Errorf("completion identity changed")
	}
	completion := map[string]any{
		"schema_version": json.Number("1"),
		"phase":          "VERIFIED",
		"transaction_id": tx,
		"journal_commit": commit,
		"target_main":    record["target_main"],
		"target_state":   record["target_state"],
		"bundle_sha256":  record["bundle_sha256"],
		"dat_sha256":     record["dat_sha256"],
		"run_id":         record["run_id"],
		"run_attempt":    record["run_attempt"],
		"downloads":      map[string]any{"release": json.Number(fmt.Sprint(counts["release"])), "cdn": json.Number(fmt.Sprint(counts["cdn"]))},
		"release_id":     before["release_id"],
		"release_commit": before["release_commit"],
		"tag_commit":     before["tag_commit"],
	}
	if recovering {
		completion["recovery_run_id"] = o.env["GITHUB_RUN_ID"]
		completion["recovery_run_attempt"] = o.env["GITHUB_RUN_ATTEMPT"]
	}
	rawComp, err := journalCanonicalBytes(completion)
	if err != nil {
		return "", err
	}
	ref := journalCompletedPrefix + tx
	if _, exists, err := o.remoteSHA(ref); err != nil {
		return "", err
	} else if exists {
		return "", fmt.Errorf("completion marker already exists")
	}
	doneAny, err := journalObjectRequest("completion-write", map[string]any{
		"record": record, "tx": tx, "commit": commit, "proof": completion,
	}, o.git)
	if err != nil {
		return "", err
	}
	done := journalString(doneAny)
	storedComp, err := o.blob(done, "delivery.json")
	if err != nil || !bytes.Equal(storedComp, rawComp) {
		return "", fmt.Errorf("completion bytes changed")
	}
	phase, err := o.observe(record, nil)
	if err != nil {
		return "", err
	}
	activeNow, activeOK, err := o.remoteSHA(journalActiveRef)
	if err != nil {
		return "", err
	}
	relNow, relOK, err := o.remoteSHA(journalReleaseRef)
	if err != nil {
		return "", err
	}
	tagNow, tagOK, err := o.remoteSHA(journalRollingRef)
	if err != nil {
		return "", err
	}
	if phase != "BOTH_COMMITTED_UNVERIFIED" || !activeOK || activeNow != commit ||
		!relOK || relNow != journalString(before["release_commit"]) ||
		!tagOK || tagNow != journalString(before["tag_commit"]) {
		return "", fmt.Errorf("refs changed before completion")
	}
	if _, err := journalRemoteRequest("remote-complete", map[string]any{
		"record": record, "tx": tx, "commit": commit, "done": done,
	}, o.git); err != nil {
		return "", wrapJournalRemoteErr(err)
	}
	doneNow, doneOK, err := o.remoteSHA(ref)
	if err != nil {
		return "", err
	}
	_, activeStill, err := o.remoteSHA(journalActiveRef)
	if err != nil {
		return "", err
	}
	if !doneOK || doneNow != done || activeStill {
		return "", fmt.Errorf("completion not confirmed")
	}
	return done, nil
}

func (o *journalOrchestrator) releaseMetadata(repo string) (map[string]any, error) {
	if !journalRepoPattern.MatchString(repo) {
		return nil, fmt.Errorf("invalid repository")
	}
	data, err := o.ghAPI("repos/" + repo + "/releases/tags/latest-optimized")
	if err != nil {
		return nil, err
	}
	if !journalMetadata(data) {
		return nil, fmt.Errorf("invalid rolling release metadata")
	}
	return data, nil
}

func (o *journalOrchestrator) captureBaseline(rollingSHA, repo string) (map[string]any, error) {
	if o.captureBaselineFn != nil {
		return o.captureBaselineFn(rollingSHA, repo)
	}
	if repo == "" {
		repo = o.env["GITHUB_REPOSITORY"]
	}
	tag, tagOK, err := o.remoteSHA(journalRollingRef)
	if err != nil {
		return nil, err
	}
	raw, rawOK, err := o.remoteSHA(journalReleaseRef)
	if err != nil {
		return nil, err
	}
	if !tagOK || !officialOID.MatchString(tag) || !rawOK || !officialOID.MatchString(raw) {
		return nil, fmt.Errorf("invalid transaction identity")
	}
	metadata, err := o.releaseMetadata(repo)
	if err != nil {
		return nil, err
	}
	assets, err := journalAssets(metadata["assets"])
	if err != nil {
		return nil, err
	}
	baseline := map[string]any{
		"release_id":     metadata["id"],
		"tag_commit":     tag,
		"release_commit": raw,
		"assets":         journalStringMapToAny(assets),
	}
	if _, err := journalBaseline(baseline, rollingSHA); err != nil {
		return nil, err
	}
	if err := o.remoteFetch(journalReleaseRef); err != nil {
		return nil, err
	}
	if err := journalRawObjects(o.git, raw, assets, "release"); err != nil {
		return nil, err
	}
	latest, err := o.releaseMetadata(repo)
	if err != nil {
		return nil, err
	}
	latestAssets, err := journalAssets(latest["assets"])
	if err != nil {
		return nil, err
	}
	tagAfter, _, err := o.remoteSHA(journalRollingRef)
	if err != nil {
		return nil, err
	}
	rawAfter, _, err := o.remoteSHA(journalReleaseRef)
	if err != nil {
		return nil, err
	}
	if tagAfter != tag || rawAfter != raw || !journalCanonicalEqual(latest["id"], baseline["release_id"]) || !maps.Equal(latestAssets, assets) {
		return nil, fmt.Errorf("rolling baseline changed during capture")
	}
	return baseline, nil
}

func (o *journalOrchestrator) restoreBundle(commit, tx, destination string) (map[string]any, error) {
	return o.readRecord(commit, tx, destination)
}

func (o *journalOrchestrator) classifyRelease(record map[string]any, candidate map[string]string, metadata map[string]any, tag, raw string) (map[string]any, error) {
	res, err := journalClassify(record, metadata, candidate, tag, raw)
	if err != nil {
		return nil, err
	}
	baseline := journalObject(record["release_baseline"])
	baseRaw := journalString(baseline["release_commit"])
	if raw != baseRaw {
		if err := o.parentIs(raw, baseRaw); err != nil {
			return nil, err
		}
		if err := journalRawObjects(o.git, raw, candidate, "release"); err != nil {
			return nil, err
		}
	} else {
		baseAssets, err := journalInventory(baseline["assets"])
		if err != nil {
			return nil, err
		}
		if err := journalRawObjects(o.git, raw, baseAssets, "release"); err != nil {
			return nil, err
		}
	}
	return res, nil
}

func (o *journalOrchestrator) recoveryPreflight(tx, destination string) (map[string]any, error) {
	activeTx, commit, record, err := o.readActive()
	if err != nil {
		return nil, err
	}
	if activeTx != tx || !journalVersion(record["schema_version"], "2") {
		return nil, fmt.Errorf("active transaction identity or baseline mismatch")
	}
	phase, err := o.observe(record, nil)
	if err != nil {
		return nil, err
	}
	if phase != "BOTH_COMMITTED_UNVERIFIED" {
		return nil, fmt.Errorf("production refs conflict or not committed")
	}
	if _, err := o.restoreBundle(commit, tx, destination); err != nil {
		return nil, err
	}
	candidate, err := journalManifestMap(destination, journalString(record["bundle_sha256"]))
	if err != nil {
		return nil, err
	}
	repo := o.env["GITHUB_REPOSITORY"]
	tag, _, err := o.remoteSHA(journalRollingRef)
	if err != nil {
		return nil, err
	}
	raw, rawOK, err := o.remoteSHA(journalReleaseRef)
	if err != nil {
		return nil, err
	}
	if !rawOK || !officialOID.MatchString(raw) {
		return nil, fmt.Errorf("invalid transaction identity")
	}
	if err := o.remoteFetch(journalReleaseRef); err != nil {
		return nil, err
	}
	metadata, err := o.releaseMetadata(repo)
	if err != nil {
		return nil, err
	}
	result, err := o.classifyRelease(record, candidate, metadata, tag, raw)
	if err != nil {
		return nil, err
	}
	current, err := o.releaseMetadata(repo)
	if err != nil {
		return nil, err
	}
	curAssets, err := journalAssets(current["assets"])
	if err != nil {
		return nil, err
	}
	metaAssets, err := journalAssets(metadata["assets"])
	if err != nil {
		return nil, err
	}
	activeNow, activeOK, err := o.remoteSHA(journalActiveRef)
	if err != nil {
		return nil, err
	}
	phaseNow, err := o.observe(record, nil)
	if err != nil {
		return nil, err
	}
	tagNow, _, err := o.remoteSHA(journalRollingRef)
	if err != nil {
		return nil, err
	}
	rawNow, _, err := o.remoteSHA(journalReleaseRef)
	if err != nil {
		return nil, err
	}
	if !activeOK || activeNow != commit || phaseNow != "BOTH_COMMITTED_UNVERIFIED" ||
		tagNow != tag || rawNow != raw ||
		!journalCanonicalEqual(current["id"], metadata["id"]) || !maps.Equal(curAssets, metaAssets) {
		return nil, fmt.Errorf("remote state changed during recovery preflight")
	}
	out := map[string]any{
		"transaction_id": tx,
		"journal_commit": commit,
		"bundle_sha256":  record["bundle_sha256"],
	}
	maps.Copy(out, result)
	return out, nil
}

func (o *journalOrchestrator) originReady(record map[string]any, candidate map[string]string, metadata, snapshot map[string]any) (bool, error) {
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return false, err
	}
	norm, err := journalParseJSON(raw)
	if err != nil {
		return false, err
	}
	return journalOrigin(record, metadata, norm, candidate)
}

func (o *journalOrchestrator) recoveryCheck(bundle, metadataPath string, env map[string]string) (map[string]any, error) {
	if o.recoveryCheckFn != nil {
		return o.recoveryCheckFn(bundle, metadataPath, env)
	}
	if env == nil {
		env = o.env
	}
	tx, commit, record, ok, err := o.authorizePublication(bundle, env)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("recovery requires active transaction")
	}
	recovering, err := o.recoveryContext(tx, record, env, false)
	if err != nil {
		return nil, err
	}
	if !recovering {
		return nil, fmt.Errorf("recovery dispatch required")
	}
	candidate, err := journalManifestMap(bundle, journalString(record["bundle_sha256"]))
	if err != nil {
		return nil, err
	}
	repo := env["GITHUB_REPOSITORY"]
	metadata, err := o.releaseMetadata(repo)
	if err != nil {
		return nil, err
	}
	metaAssets, err := journalAssets(metadata["assets"])
	if err != nil {
		return nil, err
	}
	if metadataPath != "" {
		rawSupplied, err := journalBoundedFile(metadataPath)
		if err != nil {
			return nil, err
		}
		supplied, err := journalParseJSON(rawSupplied)
		if err != nil {
			return nil, err
		}
		supAssets, err := journalAssets(supplied["assets"])
		if err != nil || !journalCanonicalEqual(supplied["id"], metadata["id"]) || !maps.Equal(supAssets, metaAssets) {
			return nil, fmt.Errorf("publisher release snapshot changed")
		}
	}
	tag, _, err := o.remoteSHA(journalRollingRef)
	if err != nil {
		return nil, err
	}
	raw, rawOK, err := o.remoteSHA(journalReleaseRef)
	if err != nil {
		return nil, err
	}
	if !rawOK || !officialOID.MatchString(raw) {
		return nil, fmt.Errorf("invalid transaction identity")
	}
	if err := o.remoteFetch(journalReleaseRef); err != nil {
		return nil, err
	}
	result, err := o.classifyRelease(record, candidate, metadata, tag, raw)
	if err != nil {
		return nil, err
	}
	current, err := o.releaseMetadata(repo)
	if err != nil {
		return nil, err
	}
	curAssets, err := journalAssets(current["assets"])
	if err != nil {
		return nil, err
	}
	activeNow, activeOK, err := o.remoteSHA(journalActiveRef)
	if err != nil {
		return nil, err
	}
	phaseNow, err := o.observe(record, nil)
	if err != nil {
		return nil, err
	}
	tagNow, _, err := o.remoteSHA(journalRollingRef)
	if err != nil {
		return nil, err
	}
	rawNow, _, err := o.remoteSHA(journalReleaseRef)
	if err != nil {
		return nil, err
	}
	if !activeOK || activeNow != commit || phaseNow != "BOTH_COMMITTED_UNVERIFIED" ||
		tagNow != tag || rawNow != raw ||
		!journalCanonicalEqual(current["id"], metadata["id"]) || !maps.Equal(curAssets, metaAssets) ||
		journalString(current["body"]) != journalString(metadata["body"]) {
		return nil, fmt.Errorf("remote state changed during recovery check")
	}
	ready, err := o.originReady(record, candidate, current, result)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	maps.Copy(out, result)
	out["origin_ready"] = ready
	return out, nil
}

func (o *journalOrchestrator) resumePrepared(tx, commit string, record map[string]any) (string, string, error) {
	recovering, err := o.recoveryContext(tx, record, o.env, true)
	if err != nil {
		return "", "", err
	}
	if !recovering {
		return "", "", fmt.Errorf("explicit prepared recovery dispatch required")
	}
	if _, exists, err := o.remoteSHA(journalCompletedPrefix + tx); err != nil {
		return "", "", err
	} else if exists {
		return "", "", fmt.Errorf("completion marker already exists")
	}
	phase, err := o.observe(record, nil)
	if err != nil {
		return "", "", err
	}
	if phase != "PREPARED" {
		return "", "", fmt.Errorf("prepared refs changed")
	}
	baseline, err := o.captureBaseline(journalString(record["rolling_sha256"]), "")
	if err != nil {
		return "", "", err
	}
	if !journalCanonicalEqual(baseline, record["release_baseline"]) {
		return "", "", fmt.Errorf("release baseline changed before prepared recovery")
	}
	aTx, aCommit, aRec, err := o.readActive()
	if err != nil {
		return "", "", err
	}
	if aTx != tx || aCommit != commit || !journalCanonicalEqual(aRec, record) {
		return "", "", fmt.Errorf("active journal changed")
	}
	baseline2, err := o.captureBaseline(journalString(record["rolling_sha256"]), "")
	if err != nil {
		return "", "", err
	}
	if !journalCanonicalEqual(baseline2, baseline) {
		return "", "", fmt.Errorf("release baseline changed")
	}
	return o.commitPrepared(commit, record)
}

func (o *journalOrchestrator) completedRecord(tx string) (string, map[string]any, map[string]any, error) {
	if !liveSHA.MatchString(tx) {
		return "", nil, nil, fmt.Errorf("invalid transaction identity")
	}
	if _, active, err := o.remoteSHA(journalActiveRef); err != nil {
		return "", nil, nil, err
	} else if active {
		return "", nil, nil, fmt.Errorf("an active promotion exists")
	}
	commit, record, err := o.fetchRecord(tx)
	if err != nil {
		return "", nil, nil, err
	}
	ref := journalCompletedPrefix + tx
	done, ok, err := o.remoteSHA(ref)
	if err != nil {
		return "", nil, nil, err
	}
	if !ok || !officialOID.MatchString(done) {
		return "", nil, nil, fmt.Errorf("invalid transaction identity")
	}
	if err := o.remoteFetch(ref); err != nil {
		return "", nil, nil, err
	}
	doneAfter, ok, err := o.remoteSHA(ref)
	if err != nil {
		return "", nil, nil, err
	}
	if !ok || doneAfter != done {
		return "", nil, nil, fmt.Errorf("completion ref moved")
	}
	proofAny, err := journalObjectRequest("completion-read", map[string]any{
		"record": record, "tx": tx, "commit": commit, "done": done,
	}, o.git)
	if err != nil {
		return "", nil, nil, err
	}
	proof := journalObject(proofAny)
	doneFinal, doneOK, err := o.remoteSHA(ref)
	if err != nil {
		return "", nil, nil, err
	}
	txFinal, txOK, err := o.remoteSHA(journalTransactionPrefix + tx)
	if err != nil {
		return "", nil, nil, err
	}
	_, activeStill, err := o.remoteSHA(journalActiveRef)
	if err != nil {
		return "", nil, nil, err
	}
	if !doneOK || doneFinal != done || !txOK || txFinal != commit || activeStill {
		return "", nil, nil, fmt.Errorf("completion refs changed")
	}
	return done, record, proof, nil
}

func (o *journalOrchestrator) confirmCompleted(tx string) (string, error) {
	done, record, proof, err := o.completedRecord(tx)
	if err != nil {
		return "", err
	}
	recovering, err := o.recoveryContext(tx, record, o.env, false)
	if err != nil {
		return "", err
	}
	if !recovering {
		return "", fmt.Errorf("explicit recovery dispatch required")
	}
	phase, err := o.observe(record, nil)
	if err != nil {
		return "", err
	}
	if phase != "BOTH_COMMITTED_UNVERIFIED" {
		return "", fmt.Errorf("completed transaction is historical; current refs differ")
	}
	tmp, err := os.MkdirTemp("", "promotion-completed-check-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	bundle := filepath.Join(tmp, "bundle")
	if _, err := o.restoreBundle(journalString(proof["journal_commit"]), tx, bundle); err != nil {
		return "", err
	}
	repo := o.env["GITHUB_REPOSITORY"]
	expected := map[string]any{
		"release_id":     proof["release_id"],
		"release_commit": proof["release_commit"],
		"tag_commit":     proof["tag_commit"],
	}
	snap1, err := o.deliverySnapshot(record, bundle, repo)
	if err != nil {
		return "", err
	}
	if !journalCanonicalEqual(snap1, expected) {
		return "", fmt.Errorf("completed delivery snapshot changed")
	}
	counts, err := o.verifyDist(filepath.Join(bundle, journalSealName), journalString(record["bundle_sha256"]),
		repo, o.env["GITHUB_STEP_SUMMARY"], false, nil)
	if err != nil {
		return "", err
	}
	if counts["release"] != 43 || counts["cdn"] != 38 {
		return "", fmt.Errorf("incomplete delivery verification")
	}
	snap2, err := o.deliverySnapshot(record, bundle, repo)
	if err != nil {
		return "", err
	}
	phase2, err := o.observe(record, nil)
	if err != nil {
		return "", err
	}
	done2, rec2, proof2, err := o.completedRecord(tx)
	if err != nil {
		return "", err
	}
	if !journalCanonicalEqual(snap2, expected) || phase2 != "BOTH_COMMITTED_UNVERIFIED" ||
		done2 != done || !journalCanonicalEqual(rec2, record) || !journalCanonicalEqual(proof2, proof) {
		return "", fmt.Errorf("completed delivery changed during verification")
	}
	fmt.Fprintf(o.stdout, "RECOVERY already verified %s completion=%s\n", tx, done)
	return done, nil
}

func (o *journalOrchestrator) resumeDelivery(tx, bundle, root string, env map[string]string) (string, error) {
	snap, err := o.recoveryCheck(bundle, "", env)
	if err != nil {
		return "", err
	}
	if snap["origin_ready"] == true {
		fmt.Fprintln(o.stdout, "RECOVERY origin already matches; skip publisher, verify delivery again")
	} else {
		if err := o.runPublisher(bundle, root, env); err != nil {
			return "", err
		}
		recheck, err := o.recoveryCheck(bundle, "", env)
		if err != nil {
			return "", err
		}
		if recheck["origin_ready"] != true {
			return "", fmt.Errorf("recovery origin not ready")
		}
	}
	return o.completeActive(tx, bundle)
}

func (o *journalOrchestrator) recoverActive(tx string) (string, bool, error) {
	if o.recoverActiveFn != nil {
		return o.recoverActiveFn(tx)
	}
	if !liveSHA.MatchString(tx) {
		return "", false, fmt.Errorf("invalid transaction identity")
	}
	_, active, err := o.remoteSHA(journalActiveRef)
	if err != nil {
		return "", false, err
	}
	if !active {
		done, err := o.confirmCompleted(tx)
		return done, err == nil, err
	}
	activeTx, commit, record, err := o.readActive()
	if err != nil {
		return "", false, err
	}
	if activeTx != tx {
		return "", false, fmt.Errorf("active transaction identity mismatch")
	}
	phase, err := o.observe(record, nil)
	if err != nil {
		return "", false, err
	}
	head, err := o.gitOut("rev-parse", "HEAD")
	if err != nil {
		return "", false, err
	}
	if phase == "PREPARED" {
		if o.cwd != o.root || head != journalString(record["base_main"]) {
			return "", false, fmt.Errorf("prepared recovery requires exact base main checkout")
		}
		if _, _, err := o.resumePrepared(tx, commit, record); err != nil {
			return "", false, err
		}
		fmt.Fprintln(o.stdout, "RECOVERY refs committed; delivery pending. Next recovery at exact target main.")
		return "", false, nil
	}
	recovering, err := o.recoveryContext(tx, record, o.env, false)
	if err != nil {
		return "", false, err
	}
	if !recovering {
		return "", false, fmt.Errorf("explicit recovery dispatch required")
	}
	if phase != "BOTH_COMMITTED_UNVERIFIED" {
		return "", false, fmt.Errorf("recovery requires both target refs; manual reconciliation required")
	}
	if _, exists, err := o.remoteSHA(journalCompletedPrefix + tx); err != nil {
		return "", false, err
	} else if exists {
		return "", false, fmt.Errorf("completion marker already exists")
	}
	if o.cwd != o.root || head != journalString(record["target_main"]) {
		return "", false, fmt.Errorf("recovery must execute from the exact target main checkout")
	}
	env := cloneEnvMap(o.env)
	env["GEOSITE_PROMOTION_TRANSACTION"] = tx
	env["GEOSITE_ROLLING_ONLY"] = "true"
	env["BUNDLE_SHA"] = journalString(record["bundle_sha256"])
	env["CANDIDATE_SHA"] = journalString(record["dat_sha256"])
	env["ROLLING_SHA"] = journalString(record["rolling_sha256"])
	tmp, err := os.MkdirTemp("", "promotion-recovery-")
	if err != nil {
		return "", false, err
	}
	defer os.RemoveAll(tmp)
	bundle := filepath.Join(tmp, "bundle")
	if _, err := o.restoreBundle(commit, tx, bundle); err != nil {
		return "", false, err
	}
	done, err := o.resumeDelivery(tx, bundle, o.root, env)
	if err != nil {
		return "", false, err
	}
	fmt.Fprintf(o.stdout, "RECOVERY verified %s completion=%s\n", tx, done)
	return done, true, nil
}

func (o *journalOrchestrator) recoverScheduled() (string, error) {
	if o.env["GITHUB_EVENT_NAME"] != "schedule" || o.env["GITHUB_REF"] != journalMainRef ||
		o.env["GEOSITE_RECOVERY_MODE"] != "true" || o.env["GEOSITE_SCHEDULE_RECOVERY"] != "true" ||
		o.env["RECOVERY_TRANSACTION_ID"] != "" {
		return "", fmt.Errorf("scheduled main recovery lane required")
	}
	if !journalPosInt.MatchString(o.env["GITHUB_RUN_ID"]) || !journalPosInt.MatchString(o.env["GITHUB_RUN_ATTEMPT"]) {
		return "", fmt.Errorf("invalid transaction identity")
	}
	raw, err := journalBoundedFile(o.env["GITHUB_EVENT_PATH"])
	if err != nil {
		return "", err
	}
	event, err := journalParseJSON(raw)
	if err != nil {
		return "", fmt.Errorf("invalid schedule event")
	}
	sched, okSched := event["schedule"].(string)
	inputs := event["inputs"]
	hasInputs := false
	if m, ok := inputs.(map[string]any); ok && len(m) > 0 {
		hasInputs = true
	} else if inputs != nil {
		if _, ok := inputs.(map[string]any); !ok {
			hasInputs = true
		}
	}
	if !okSched || sched == "" || hasInputs {
		return "", fmt.Errorf("invalid schedule event")
	}
	base := o.env["GITHUB_SHA"]
	if !officialOID.MatchString(base) {
		return "", fmt.Errorf("invalid transaction identity")
	}
	head, err := o.gitOut("rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	remoteMain, _, err := o.remoteSHA(journalMainRef)
	if err != nil {
		return "", err
	}
	if o.cwd != o.root || head != base || remoteMain != base {
		return "", fmt.Errorf("scheduled recovery requires exact current main checkout")
	}
	_, active, err := o.remoteSHA(journalActiveRef)
	if err != nil {
		return "", err
	}
	if !active {
		if err := o.requireIdle(); err != nil {
			return "", err
		}
		remoteMain2, _, err := o.remoteSHA(journalMainRef)
		if err != nil {
			return "", err
		}
		if remoteMain2 != base {
			return "", fmt.Errorf("main changed before idle confirmation")
		}
		return "idle", nil
	}
	tx, commit, record, err := o.readActive()
	if err != nil {
		return "", err
	}
	phase, err := o.observe(record, nil)
	if err != nil {
		return "", err
	}
	if phase != "PREPARED" && phase != "BOTH_COMMITTED_UNVERIFIED" {
		return "", fmt.Errorf("conflicting active transaction; production writes blocked")
	}
	activeNow, activeOK, err := o.remoteSHA(journalActiveRef)
	if err != nil {
		return "", err
	}
	if !activeOK || activeNow != commit {
		return "", fmt.Errorf("active journal moved")
	}
	o.env["RECOVERY_TRANSACTION_ID"] = tx
	defer delete(o.env, "RECOVERY_TRANSACTION_ID")

	recovering, err := o.recoveryContext(tx, record, o.env, phase == "PREPARED")
	if err != nil {
		return "", err
	}
	if !recovering {
		return "", fmt.Errorf("scheduled recovery not authorized")
	}
	done, hasDone, err := o.recoverActive(tx)
	if err != nil {
		return "", err
	}
	if phase == "PREPARED" {
		phaseAfter, err := o.observe(record, nil)
		if err != nil {
			return "", err
		}
		activeAfter, activeOK, err := o.remoteSHA(journalActiveRef)
		if err != nil {
			return "", err
		}
		if hasDone || phaseAfter != "BOTH_COMMITTED_UNVERIFIED" || !activeOK || activeAfter != commit {
			return "", fmt.Errorf("prepared recovery not confirmed")
		}
		return "refs_committed", nil
	}
	_, activeStill, err := o.remoteSHA(journalActiveRef)
	if err != nil {
		return "", err
	}
	compAfter, compOK, err := o.remoteSHA(journalCompletedPrefix + tx)
	if err != nil {
		return "", err
	}
	if !hasDone || activeStill || !compOK || compAfter != done {
		return "", fmt.Errorf("scheduled completion not confirmed")
	}
	return "delivery_verified", nil
}

// journalFlagsFirst preserves Python argparse compatibility: the legacy CLI
// accepts options both before and after positional bundle paths. Go's flag
// package stops at the first positional argument, so normalize recognized
// option tokens before parsing without changing positional order.
func journalFlagsFirst(args []string) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			flags = append(flags, arg)
			if !strings.Contains(arg, "=") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		positional = append(positional, arg)
	}
	return append(flags, positional...)
}

// journalOrchestratorCLI handles direct CLI subcommands matching promotion_transaction_journal.py.
func journalOrchestratorCLI(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: journal-release <guard|authorize-publication|recovery-preflight|recovery-check|recover|recover-scheduled> ...")
	}
	o, err := newDefaultJournalOrchestrator()
	if err != nil {
		return err
	}
	mode := args[0]
	fs := flag.NewFlagSet("journal-release "+mode, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	txFlag := fs.String("transaction-id", "", "")
	metaFlag := fs.String("metadata", "", "")
	activateFlag := fs.Bool("activate", true, "")
	if err := fs.Parse(journalFlagsFirst(args[1:])); err != nil {
		return err
	}
	rest := fs.Args()

	switch mode {
	case "guard":
		if err := o.requireIdle(); err != nil {
			return err
		}
		fmt.Fprintln(o.stdout, "Promotion journal: no active transaction")
		return nil
	case "capture-baseline":
		if len(rest) != 1 || !liveSHA.MatchString(rest[0]) {
			return fmt.Errorf("capture-baseline requires a rolling SHA-256")
		}
		baseline, err := o.captureBaseline(rest[0], "")
		if err != nil {
			return err
		}
		return json.NewEncoder(o.stdout).Encode(baseline)
	case "prepare":
		if len(rest) != 1 {
			return fmt.Errorf("prepare requires a validated bundle directory")
		}
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, journalMaxFileBytes+1))
		if err != nil || len(raw) == 0 || len(raw) > journalMaxFileBytes {
			return fmt.Errorf("invalid transaction descriptor input")
		}
		record, err := journalParseJSON(raw)
		if err != nil {
			return err
		}
		tx, commit, err := o.persistPrepared(record, rest[0], *activateFlag)
		if err != nil {
			return err
		}
		return json.NewEncoder(o.stdout).Encode(map[string]string{"transaction_id": tx, "journal_commit": commit})
	case "apply-active":
		if len(rest) != 1 {
			return fmt.Errorf("apply-active requires a transaction ID")
		}
		mainCommit, stateCommit, err := o.applyActive(rest[0])
		if err != nil {
			return err
		}
		return json.NewEncoder(o.stdout).Encode(map[string]string{"target_main": mainCommit, "target_state": stateCommit})
	case "complete-active":
		if len(rest) != 2 {
			return fmt.Errorf("complete-active requires a transaction ID and bundle directory")
		}
		done, err := o.completeActive(rest[0], rest[1])
		if err != nil {
			return err
		}
		fmt.Fprintln(o.stdout, done)
		return nil
	case "recover":
		if !liveSHA.MatchString(*txFlag) {
			return fmt.Errorf("invalid transaction identity")
		}
		_, _, err := o.recoverActive(*txFlag)
		return err
	case "recover-scheduled":
		disp, err := o.recoverScheduled()
		if err != nil {
			return err
		}
		if outPath := o.env["GITHUB_OUTPUT"]; outPath != "" {
			f, err := os.OpenFile(outPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
			if err != nil {
				return err
			}
			_, werr := fmt.Fprintf(f, "disposition=%s\n", disp)
			cerr := f.Close()
			if werr != nil {
				return werr
			}
			if cerr != nil {
				return cerr
			}
		}
		fmt.Fprintf(o.stdout, "SCHEDULED_RECOVERY %s\n", disp)
		return nil
	case "recovery-check":
		if len(rest) != 1 {
			return fmt.Errorf("recovery-check requires bundle")
		}
		res, err := o.recoveryCheck(rest[0], *metaFlag, nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(o.stdout, journalString(res["release_commit"]))
		return nil
	case "recovery-preflight":
		if len(rest) != 1 || !liveSHA.MatchString(*txFlag) {
			return fmt.Errorf("recovery-preflight requires a new bundle directory and --transaction-id")
		}
		res, err := o.recoveryPreflight(*txFlag, rest[0])
		if err != nil {
			return err
		}
		enc := json.NewEncoder(o.stdout)
		return enc.Encode(res)
	case "authorize-publication":
		if len(rest) != 1 {
			return fmt.Errorf("authorize-publication requires bundle")
		}
		if _, _, _, _, err := o.authorizePublication(rest[0], nil); err != nil {
			return err
		}
		fmt.Fprintln(o.stdout, "Promotion journal: publication authorized")
		return nil
	default:
		return fmt.Errorf("unknown journal orchestrator mode: %s", mode)
	}
}

func journalCollectCyclePublicIPs(cycles []any) []any {
	seen := map[string]bool{}
	for _, c := range cycles {
		cm := journalObject(c)
		if cm == nil {
			continue
		}
		for _, av := range journalObject(cm["asns"]) {
			am := journalObject(av)
			if am == nil {
				continue
			}
			for _, field := range []string{"ip", "exit_ip"} {
				s := journalString(am[field])
				if s == "" || seen[s] {
					continue
				}
				if ip, err := netip.ParseAddr(s); err == nil && ip.Zone() == "" && publicASNIP(ip.Unmap()) {
					seen[s] = true
				}
			}
		}
	}
	out := make([]any, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	return out
}

func journalUsageNumbers(usage map[string]map[string]int) map[string]any {
	out := make(map[string]any, len(usage))
	for k, v := range usage {
		out[k] = map[string]any{"promotions": json.Number(strconv.Itoa(v["promotions"])), "exclusions": json.Number(strconv.Itoa(v["exclusions"]))}
	}
	return out
}
