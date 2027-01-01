package journal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	JournalReceiptDir   = "data/auto-promotion-receipts"
	JournalSealName     = "release-bundle.sha256sum"
	JournalMaxFileBytes = 16 * 1024 * 1024
	JournalRecoveryKind = "parking_recovery"
	JournalParkingKind  = "parking_retirement"
	JournalSeedsPath    = "data/corporate_discovery_seeds.tsv"
	JournalTrafficPath  = "data/auto-direct-traffic-candidates.tsv"
	JournalParkingReg   = "data/parking-fingerprints.json"
)

var (
	JournalRepoPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	JournalPosInt      = regexp.MustCompile(`^[1-9][0-9]*$`)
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

func JournalGitInDir(dir string) Git {
	return func(env []string, input []byte, limit int, args ...string) ([]byte, error) {
		full := append([]string{"-C", dir}, args...)
		return JournalGitCommand(env, input, limit, full...)
	}
}

func JournalParseJSON(raw []byte) (map[string]any, error) {
	if len(raw) == 0 || len(raw) > JournalMaxFileBytes {
		return nil, fmt.Errorf("invalid JSON document")
	}
	var value map[string]any
	if err := decodeStrictJSON(raw, &value); err != nil || value == nil {
		return nil, fmt.Errorf("invalid JSON document")
	}
	return value, nil
}

func JournalSHA256(raw []byte) string {
	return sha256Hex(raw)
}

func JournalCanonicalBytes(v any) ([]byte, error) {
	return canonicalJSONLine(v)
}

func journalRecordID(record map[string]any) (string, error) {
	raw, err := JournalCanonicalBytes(record)
	if err != nil {
		return "", err
	}
	return JournalSHA256(raw), nil
}

func journalBoundedFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("invalid bundle file")
	}
	if info.Size() <= 0 || info.Size() > JournalMaxFileBytes {
		return nil, fmt.Errorf("invalid bundle file size")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("invalid bundle file")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, JournalMaxFileBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > JournalMaxFileBytes {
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

func CloneEnvMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	maps.Copy(out, m)
	return out
}

type Orchestrator struct {
	git          Git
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

func NewDefaultJournalOrchestrator() (*Orchestrator, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	root := cwd
	if out, err := JournalGitCommand(nil, nil, 64*1024, "rev-parse", "--show-toplevel"); err == nil {
		if r := strings.TrimSpace(string(out)); r != "" {
			root = r
		}
	}
	o := &Orchestrator{
		git:    JournalGitCommand,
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
	raw, err := runGHAPI(context.Background(), endpoint)
	if err != nil {
		return nil, err
	}
	return JournalParseJSON(raw)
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
	return deliveryPublish(bundle, root, env)
}

func (o *Orchestrator) GitOut(args ...string) (string, error) {
	raw, err := o.git(nil, nil, JournalMaxFileBytes, args...)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func (o *Orchestrator) Blob(commit, name string) ([]byte, error) {
	return JournalBlob(o.git, commit, name)
}

func (o *Orchestrator) RegularBlob(commit, path string) ([]byte, error) {
	out, err := o.GitOut("ls-tree", commit, "--", path)
	if err != nil {
		return nil, fmt.Errorf("unexpected transaction file type: %s", path)
	}
	expected := regexp.MustCompile(`^100644 blob [0-9a-f]{40}\t` + regexp.QuoteMeta(path) + `$`)
	if !expected.MatchString(out) {
		return nil, fmt.Errorf("unexpected transaction file type: %s", path)
	}
	return o.Blob(commit, path)
}

func (o *Orchestrator) parentIs(commit, parent string) error {
	out, err := o.GitOut("rev-list", "--parents", "-n", "1", commit)
	if err != nil {
		return fmt.Errorf("target commit does not descend directly from expected source")
	}
	fields := strings.Fields(out)
	if len(fields) != 2 || fields[0] != commit || fields[1] != parent {
		return fmt.Errorf("target commit does not descend directly from expected source")
	}
	return nil
}

func JournalDecodeState(raw []byte) (map[string]any, error) {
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

func (o *Orchestrator) ReconcileReceipts(baseMain string, state map[string]any) (map[string]any, error) {
	out, err := o.GitOut("ls-tree", "-r", "--name-only", baseMain, "--", JournalReceiptDir)
	if err != nil {
		return nil, fmt.Errorf("list promotion receipts: %w", err)
	}
	rows := []any{}
	for _, p := range strings.Split(out, "\n") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		raw, err := o.RegularBlob(baseMain, p)
		if err != nil {
			return nil, err
		}
		receipt, err := journalParseReceipt(raw)
		if err != nil {
			return nil, err
		}
		commitOut, err := o.GitOut("log", "-n", "1", "--format=%H", baseMain, "--", p)
		if err != nil || !officialOID.MatchString(commitOut) {
			return nil, fmt.Errorf("unable to resolve receipt commit for %s", p)
		}
		rows = append(rows, map[string]any{"path": p, "commit": commitOut, "receipt": receipt})
	}
	res, err := JournalReceiptHistory(map[string]any{"state": state, "receipts": rows})
	if err != nil {
		return nil, err
	}
	obj := JournalObject(res)
	if obj == nil {
		return nil, fmt.Errorf("invalid receipt history result")
	}
	if u := JournalObject(obj["usage"]); u != nil {
		return u, nil
	}
	if um, ok := obj["usage"].(map[string]map[string]int); ok {
		return journalUsageNumbers(um), nil
	}
	return nil, fmt.Errorf("invalid receipt history usage")
}

func JournalMutationPaths(receipt map[string]any) ([]string, error) {
	paths := []string{JournalLocal, JournalApproved}
	hasUnreg, hasParkingOrRec := false, false
	for _, key := range []string{"promotions", "exclusions"} {
		ops, ok := receipt[key].([]any)
		if !ok {
			return nil, fmt.Errorf("invalid promotion operations")
		}
		for _, v := range ops {
			op := JournalObject(v)
			if op == nil {
				return nil, fmt.Errorf("invalid promotion operation")
			}
			kind := JournalString(op["kind"])
			if key == "promotions" && kind == JournalRecoveryKind {
				hasParkingOrRec = true
			} else if key == "exclusions" {
				if kind == JournalParkingKind {
					hasParkingOrRec = true
				} else if kind == "" {
					hasUnreg = true
				}
			}
		}
	}
	if hasUnreg {
		paths = append(paths, JournalUnregistered, JournalFullLosses)
	}
	if hasParkingOrRec {
		paths = append(paths, JournalRegistry)
	}
	return paths, nil
}

const journalCarryoverMaxDays = 7

func journalCarryoverCycleAllowed(evidenceCycle, currentCycle string) bool {
	if evidenceCycle == "" || currentCycle == "" {
		return false
	}
	if evidenceCycle == currentCycle {
		return true
	}
	evDay, err := time.Parse("2006-01-02", evidenceCycle)
	if err != nil {
		return false
	}
	curDay, err := time.Parse("2006-01-02", currentCycle)
	if err != nil {
		return false
	}
	days := int(curDay.Sub(evDay).Hours() / 24)
	return evDay.Before(curDay) && days > 0 && days <= journalCarryoverMaxDays
}

func (o *Orchestrator) validateTransitionEvidence(state, receipt, record map[string]any) error {
	exclusions, ok := receipt["exclusions"].([]any)
	if !ok {
		return fmt.Errorf("invalid promotion operations")
	}
	promotions, ok := receipt["promotions"].([]any)
	if !ok {
		return fmt.Errorf("invalid promotion operations")
	}
	cycle := JournalString(receipt["cycle_key"])
	base := JournalString(receipt["base_main"])
	if record != nil {
		cycle = JournalString(record["cycle"])
		base = JournalString(record["base_main"])
	}
	domains := JournalObject(state["domains"])
	recObs := JournalObject(state["recovery_observations"])
	recApplied := JournalObject(state["recovery_applied"])

	// Validate parking recovery promotions.
	for _, rawOp := range promotions {
		op := JournalObject(rawOp)
		if op == nil {
			return fmt.Errorf("invalid promotion operation")
		}
		kind := JournalString(op["kind"])
		if kind == "" {
			if _, hasEv := op["recovery_event"]; hasEv {
				return fmt.Errorf("unrecognized promotion operation")
			}
			if _, hasDec := op["decision"]; hasDec {
				return fmt.Errorf("unrecognized promotion operation")
			}
			continue
		}
		if kind != JournalRecoveryKind {
			return fmt.Errorf("unrecognized promotion operation")
		}
		if !JournalExactFields(op, "kind", "host", "rule", "operation_id", "state_row_sha256",
			"recovery_state_sha256", "registry_entry_sha256", "cycles", "reasons", "recovery_event") {
			return fmt.Errorf("invalid recovery operation schema")
		}
		host := JournalString(op["host"])
		opID := JournalString(op["operation_id"])
		row := JournalObject(domains[host])
		obs := JournalObject(recObs[host])
		cycles, okCycles := op["cycles"].([]any)
		reasons, okReasons := op["reasons"].([]any)
		event := JournalObject(op["recovery_event"])
		if !vpnValidHost(host) || op["rule"] != "full:"+host || row == nil || obs == nil ||
			JournalString(row["quarantine_status"]) != "excluded" || row["parking_shadow_only"] != false ||
			JournalString(row["rule_type"]) != "full:" || JournalString(row["retirement_operation_id"]) != opID ||
			(recApplied != nil && recApplied[opID] != nil) ||
			!okCycles || len(cycles) != 2 || !okReasons || len(reasons) == 0 || event == nil {
			return fmt.Errorf("missing current recovery proof")
		}
		obsCycle := JournalString(obs["last_cycle"])
		rowDigest, err := JournalLogicalDigest(row)
		obsDigest, err2 := JournalLogicalDigest(obs)
		if err != nil || err2 != nil || rowDigest != JournalString(op["state_row_sha256"]) ||
			obsDigest != JournalString(op["recovery_state_sha256"]) ||
			JournalString(obs["status"]) != "ready_for_recovery" || JournalString(obs["operation_id"]) != opID ||
			!journalCarryoverCycleAllowed(obsCycle, cycle) || !reflect.DeepEqual(obs["receipts"], op["cycles"]) {
			return fmt.Errorf("missing current recovery proof")
		}
		lastCycle := JournalObject(cycles[len(cycles)-1])
		lastSHA := JournalString(lastCycle["source_sha"])
		sourceSHAOK := true
		if base != "" {
			if obsCycle == cycle {
				sourceSHAOK = lastSHA == base
			} else {
				sourceSHAOK = officialOID.MatchString(lastSHA)
			}
		}
		if lastCycle == nil || JournalString(lastCycle["cycle_key"]) != obsCycle || !sourceSHAOK {
			return fmt.Errorf("missing current recovery proof")
		}
		evOK, err := journalLifecycleRequest("evidence-recovery", map[string]any{
			"host": host, "cycles": cycles, "public_ips": JournalCollectCyclePublicIPs(cycles),
		})
		if err != nil || evOK != true {
			return fmt.Errorf("missing current recovery proof")
		}
		evPayload := map[string]any{"cycles": cycles, "reasons": reasons}
		evHash, err := JournalLogicalDigest(evPayload)
		if err != nil {
			return err
		}
		expectedEv := map[string]any{"operation_id": opID, "restored_on": obsCycle, "evidence_sha256": evHash}
		recID, err := JournalLogicalDigest(expectedEv)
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
		op := JournalObject(rawOp)
		if op == nil {
			return fmt.Errorf("invalid promotion operation")
		}
		kind := JournalString(op["kind"])
		if kind == "" {
			if _, hasReg := op["registry_entry"]; hasReg {
				return fmt.Errorf("unrecognized or shadow-only exclusion operation")
			}
			if _, hasDec := op["decision"]; hasDec {
				return fmt.Errorf("unrecognized or shadow-only exclusion operation")
			}
			continue
		}
		if kind != JournalParkingKind {
			return fmt.Errorf("unrecognized or shadow-only exclusion operation")
		}
		host := JournalString(op["host"])
		row := JournalObject(domains[host])
		rowCycle := JournalString(row["cycle_key"])
		if row == nil || !JournalExactFields(op, "kind", "host", "rule", "state_row_sha256", "cycles", "scope", "registry_entry") ||
			JournalString(op["rule"]) != "full:"+host || JournalString(row["rule_type"]) != "full:" ||
			JournalString(row["quarantine_status"]) != "ready_for_parked_exclusion" ||
			row["parking_shadow_only"] != true || !JournalAdmissionPublished(row) ||
			!journalCarryoverCycleAllowed(rowCycle, cycle) {
			return fmt.Errorf("parking operation missing current source-bound State proof")
		}
		rowDigest, err := JournalLogicalDigest(row)
		if err != nil || rowDigest != JournalString(op["state_row_sha256"]) ||
			!reflect.DeepEqual(op["cycles"], row["parking_receipts"]) ||
			!reflect.DeepEqual(op["scope"], row["parking_scope"]) {
			return fmt.Errorf("parking operation missing current source-bound State proof")
		}
		cycles, ok := op["cycles"].([]any)
		if !ok || !journalParkingRequiredCycles(cycles) {
			return fmt.Errorf("parking operation missing current source-bound State proof")
		}
		lastCycle := JournalObject(cycles[len(cycles)-1])
		lastSHA := JournalString(lastCycle["source_sha"])
		sourceSHAOK := true
		if base != "" {
			if rowCycle == cycle {
				sourceSHAOK = lastSHA == base
			} else {
				sourceSHAOK = officialOID.MatchString(lastSHA)
			}
		}
		if lastCycle == nil || !sourceSHAOK {
			return fmt.Errorf("parking operation missing current source-bound State proof")
		}
		regBytes, err := o.RegularBlob(base, JournalParkingReg)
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
		pubIPs := JournalCollectCyclePublicIPs(cycles)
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

func (o *Orchestrator) validateExactTransition(record, receipt map[string]any, receiptPath string) error {
	base := JournalString(record["base_main"])
	mainCommit := JournalString(record["target_main"])
	baseState := JournalString(record["base_state"])
	targetState := JournalString(record["target_state"])

	beforeRaw, err := o.RegularBlob(baseState, JournalStatePath)
	if err != nil {
		return err
	}
	before, err := JournalDecodeState(beforeRaw)
	if err != nil {
		return err
	}
	afterRaw, err := o.RegularBlob(targetState, JournalStatePath)
	if err != nil {
		return err
	}
	after, err := JournalDecodeState(afterRaw)
	if err != nil {
		return err
	}
	usageMap, err := o.ReconcileReceipts(base, before)
	if err != nil {
		return err
	}
	cycle := JournalString(record["cycle"])
	actualUsage := map[string]any{"promotions": json.Number("0"), "exclusions": json.Number("0")}
	if u := JournalObject(usageMap[cycle]); u != nil {
		actualUsage = u
	}

	stamps := map[string]any{}
	afterDomains := JournalObject(after["domains"])
	afterRec := JournalObject(after["recovery_applied"])
	for _, key := range []string{"promotions", "exclusions"} {
		ops, ok := receipt[key].([]any)
		if !ok {
			return fmt.Errorf("invalid promotion operations")
		}
		for _, rawOp := range ops {
			op := JournalObject(rawOp)
			host, okHost := op["host"].(string)
			if op == nil || !okHost {
				return fmt.Errorf("invalid promotion operation")
			}
			var applied map[string]any
			if key == "promotions" && JournalString(op["kind"]) == JournalRecoveryKind {
				applied = JournalObject(afterRec[JournalString(op["operation_id"])])
			} else {
				applied = JournalObject(afterDomains[host])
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
	expected, err := JournalReceiptTransition(map[string]any{
		"state": before, "receipt": receipt, "commit": mainCommit,
		"stamps": stamps, "record": record, "usage": actualUsage,
	})
	if err != nil {
		return err
	}
	expectedCanon, err := JournalCanonicalBytes(expected)
	if err != nil {
		return err
	}
	afterCanon, err := JournalCanonicalBytes(after)
	if err != nil {
		return err
	}
	if !bytes.Equal(expectedCanon, afterCanon) {
		return fmt.Errorf("target State contains unreceipted changes")
	}

	existing, err := o.GitOut("ls-tree", base, "--", receiptPath)
	if err != nil {
		return fmt.Errorf("check existing promotion receipt: %w", err)
	}
	if existing != "" {
		return fmt.Errorf("promotion receipt already exists")
	}
	if _, err := o.RegularBlob(mainCommit, receiptPath); err != nil {
		return err
	}

	paths, err := JournalMutationPaths(receipt)
	if err != nil {
		return err
	}
	diffOut, err := o.GitOut("diff", "--name-only", base, mainCommit)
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
		raw, err := o.RegularBlob(base, p)
		if err != nil {
			return err
		}
		files[p] = string(raw)
	}
	mutReq := map[string]any{"receipt": receipt, "files": files}
	if regRaw, hasReg := files[JournalRegistry].(string); hasReg {
		regObj, rErr := JournalParseJSON([]byte(regRaw))
		if rErr != nil {
			return fmt.Errorf("invalid retirement registry schema")
		}
		mutReq["registry"] = regObj
	}
	mutated, err := JournalReceiptMutation(mutReq)
	if err != nil {
		return err
	}
	mutMap, ok := mutated.(map[string]string)
	if !ok {
		return fmt.Errorf("invalid receipt mutation output")
	}
	for _, p := range paths {
		actualBytes, err := o.RegularBlob(mainCommit, p)
		if err != nil {
			return err
		}
		if string(actualBytes) != mutMap[p] {
			return fmt.Errorf("target main differs from receipted edits: %s", p)
		}
	}
	return nil
}

func (o *Orchestrator) validateTargets(record map[string]any) error {
	for _, key := range []string{"base_main", "base_state", "target_main", "target_state"} {
		if !officialOID.MatchString(JournalString(record[key])) {
			return fmt.Errorf("invalid transaction identity")
		}
	}
	for _, key := range []string{"bundle_sha256", "dat_sha256", "rolling_sha256", "floor_sha256", "receipt_sha256"} {
		if !liveSHA.MatchString(JournalString(record[key])) {
			return fmt.Errorf("invalid transaction identity")
		}
	}
	if err := o.parentIs(JournalString(record["target_main"]), JournalString(record["base_main"])); err != nil {
		return err
	}
	if err := o.parentIs(JournalString(record["target_state"]), JournalString(record["base_state"])); err != nil {
		return err
	}
	stateDiff, err := o.GitOut("diff", "--name-only", JournalString(record["base_state"]), JournalString(record["target_state"]))
	if err != nil || stateDiff != JournalStatePath {
		return fmt.Errorf("target state changes unexpected files")
	}
	receiptPath := JournalReceiptDir + "/" + JournalString(record["base_state"]) + ".json"
	mainDiff, err := o.GitOut("diff", "--name-only", JournalString(record["base_main"]), JournalString(record["target_main"]))
	if err != nil || !slices.Contains(strings.Split(mainDiff, "\n"), receiptPath) {
		return fmt.Errorf("missing target main receipt")
	}
	rawReceipt, err := o.Blob(JournalString(record["target_main"]), receiptPath)
	if err != nil {
		return err
	}
	if JournalSHA256(rawReceipt) != JournalString(record["receipt_sha256"]) {
		return fmt.Errorf("promotion receipt hash mismatch")
	}
	receipt, err := journalParseReceipt(rawReceipt)
	if err != nil {
		return err
	}
	targetStateRaw, err := o.Blob(JournalString(record["target_state"]), JournalStatePath)
	if err != nil {
		return err
	}
	targetState, err := JournalDecodeState(targetStateRaw)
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

func (o *Orchestrator) validateDescriptor(record map[string]any) error {
	if err := journalDescriptor(record); err != nil {
		return err
	}
	return o.validateTargets(record)
}

func (o *Orchestrator) verifyBundle(dir string, record map[string]any) error {
	_, err := journalDirectoryBundle(dir, record)
	return err
}

func (o *Orchestrator) readRecord(commit, tx, destination string) (map[string]any, error) {
	if !officialOID.MatchString(commit) || !liveSHA.MatchString(tx) {
		return nil, fmt.Errorf("invalid transaction identity")
	}
	raw, err := o.Blob(commit, "transaction.json")
	if err != nil {
		return nil, err
	}
	record, err := stateCodecParse(raw)
	if err != nil {
		return nil, err
	}
	canon, err := JournalCanonicalBytes(record)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canon, raw) || JournalSHA256(canon) != tx {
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

func (o *Orchestrator) RemoteSHA(ref string) (string, bool, error) {
	v, err := JournalRemoteRead(o.git, ref)
	if err != nil {
		return "", false, wrapJournalRemoteErr(err)
	}
	if v == nil {
		return "", false, nil
	}
	return JournalString(v), true, nil
}

func (o *Orchestrator) remoteFetch(ref string) error {
	_, err := journalRemoteRequest("remote-fetch", map[string]any{"ref": ref}, o.git)
	return wrapJournalRemoteErr(err)
}

func (o *Orchestrator) Observe(record map[string]any, getRef func(string) (any, error)) (string, error) {
	if getRef != nil {
		m, err := getRef(JournalMainRef)
		if err != nil {
			return "", err
		}
		s, err := getRef(JournalStateRef)
		if err != nil {
			return "", err
		}
		return journalRemotePhase(record, m, s)
	}
	res, err := journalRemoteRequest("remote-Observe", map[string]any{"record": record}, o.git)
	if err != nil {
		return "", wrapJournalRemoteErr(err)
	}
	return JournalString(res), nil
}

func (o *Orchestrator) fetchRecord(tx string) (string, map[string]any, error) {
	if o.fetchRecordFn != nil {
		return o.fetchRecordFn(tx)
	}
	if !liveSHA.MatchString(tx) {
		return "", nil, fmt.Errorf("invalid transaction identity")
	}
	ref := JournalTransactionPrefix + tx
	commit, ok, err := o.RemoteSHA(ref)
	if err != nil {
		return "", nil, err
	}
	if !ok {
		return "", nil, fmt.Errorf("transaction journal missing")
	}
	if err := o.remoteFetch(ref); err != nil {
		return "", nil, err
	}
	after, ok, err := o.RemoteSHA(ref)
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

func (o *Orchestrator) RequireIdle() error {
	_, ok, err := o.RemoteSHA(JournalActiveRef)
	if err != nil {
		return err
	}
	if ok {
		return fmt.Errorf("unfinished promotion transaction; production writes blocked")
	}
	return nil
}

func (o *Orchestrator) readActive() (string, string, map[string]any, error) {
	commit, ok, err := o.RemoteSHA(JournalActiveRef)
	if err != nil {
		return "", "", nil, err
	}
	if !ok {
		return "", "", nil, fmt.Errorf("no active promotion transaction")
	}
	if err := o.remoteFetch(JournalActiveRef); err != nil {
		return "", "", nil, err
	}
	after, ok, err := o.RemoteSHA(JournalActiveRef)
	if err != nil {
		return "", "", nil, err
	}
	if !ok || after != commit {
		return "", "", nil, fmt.Errorf("active journal moved during fetch")
	}
	raw, err := o.Blob(commit, "transaction.json")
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
	txCommit, ok, err := o.RemoteSHA(JournalTransactionPrefix + tx)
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
	finalCommit, ok, err := o.RemoteSHA(JournalActiveRef)
	if err != nil {
		return "", "", nil, err
	}
	if !ok || finalCommit != commit {
		return "", "", nil, fmt.Errorf("active journal moved during verification")
	}
	return tx, commit, verified, nil
}

func JournalCanonicalEqual(a, b any) bool {
	ca, err1 := JournalCanonicalBytes(a)
	cb, err2 := JournalCanonicalBytes(b)
	return err1 == nil && err2 == nil && bytes.Equal(ca, cb)
}

func (o *Orchestrator) PersistPrepared(record map[string]any, bundle string, activate bool) (string, string, error) {
	ev := JournalString(record["event"])
	if o.env["GITHUB_REF"] != JournalMainRef || (ev != "schedule" && ev != "workflow_dispatch") ||
		JournalString(record["base_main"]) != o.env["GITHUB_SHA"] ||
		ev != o.env["GITHUB_EVENT_NAME"] ||
		JournalString(record["run_id"]) != o.env["GITHUB_RUN_ID"] ||
		JournalString(record["run_attempt"]) != o.env["GITHUB_RUN_ATTEMPT"] {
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
	ref := JournalTransactionPrefix + tx
	_, exists, err := o.RemoteSHA(ref)
	if err != nil {
		return "", "", err
	}
	if exists {
		commit, saved, err := o.fetchRecord(tx)
		if err != nil {
			return "", "", err
		}
		if !JournalCanonicalEqual(saved, record) {
			return "", "", fmt.Errorf("conflicting journal record")
		}
		if activate {
			activeCommit, ok, err := o.RemoteSHA(JournalActiveRef)
			if err != nil {
				return "", "", err
			}
			phase, err := o.Observe(record, nil)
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
		if err := o.RequireIdle(); err != nil {
			return "", "", err
		}
	}
	phase, err := o.Observe(record, nil)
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
	commit := JournalString(commitAny)
	savedLocal, err := o.readRecord(commit, tx, "")
	if err != nil || !JournalCanonicalEqual(savedLocal, record) {
		return "", "", fmt.Errorf("local journal verification failed")
	}
	phase, err = o.Observe(record, nil)
	if err != nil {
		return "", "", err
	}
	if phase != "PREPARED" {
		return "", "", fmt.Errorf("source refs moved before journal push")
	}
	if journalVersion(record["schema_version"], "2") {
		baseline, err := o.CaptureBaseline(JournalString(record["rolling_sha256"]), "")
		if err != nil {
			return "", "", err
		}
		if !JournalCanonicalEqual(baseline, record["release_baseline"]) {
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
	if confirmed != commit || !JournalCanonicalEqual(saved, record) {
		return "", "", fmt.Errorf("journal push not confirmed")
	}
	if activate {
		activeCommit, ok, err := o.RemoteSHA(JournalActiveRef)
		if err != nil {
			return "", "", err
		}
		if !ok || activeCommit != commit {
			return "", "", fmt.Errorf("active journal push not confirmed")
		}
	}
	return tx, commit, nil
}

func (o *Orchestrator) ApplyActive(tx string) (string, string, error) {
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
	if o.env["GITHUB_REF"] != JournalMainRef ||
		JournalString(record["base_main"]) != o.env["GITHUB_SHA"] ||
		JournalString(record["event"]) != o.env["GITHUB_EVENT_NAME"] ||
		JournalString(record["run_id"]) != o.env["GITHUB_RUN_ID"] ||
		JournalString(record["run_attempt"]) != o.env["GITHUB_RUN_ATTEMPT"] {
		return "", "", fmt.Errorf("apply requires the exact trusted initiating run")
	}
	return o.commitPrepared(commit, record)
}

func (o *Orchestrator) commitPrepared(commit string, record map[string]any) (string, string, error) {
	phase, err := o.Observe(record, nil)
	if err != nil {
		return "", "", err
	}
	if phase != "PREPARED" {
		return "", "", fmt.Errorf("production refs no longer match prepared transaction")
	}
	activeCommit, ok, err := o.RemoteSHA(JournalActiveRef)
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
	phase, err = o.Observe(record, nil)
	if err != nil {
		return "", "", err
	}
	activeCommit, ok, err = o.RemoteSHA(JournalActiveRef)
	if err != nil {
		return "", "", err
	}
	if phase != "BOTH_COMMITTED_UNVERIFIED" || !ok || activeCommit != commit {
		return "", "", fmt.Errorf("atomic promotion not confirmed")
	}
	return JournalString(record["target_main"]), JournalString(record["target_state"]), nil
}

func (o *Orchestrator) recoveryContext(tx string, record map[string]any, env map[string]string, prepared bool) (bool, error) {
	if env["GEOSITE_RECOVERY_MODE"] != "true" {
		return false, nil
	}
	eventName := env["GITHUB_EVENT_NAME"]
	expectedSHA := JournalString(record["target_main"])
	if prepared {
		expectedSHA = JournalString(record["base_main"])
	}
	if env["GITHUB_REF"] != JournalMainRef || (eventName != "workflow_dispatch" && eventName != "schedule") ||
		env["GITHUB_SHA"] != expectedSHA || !journalVersion(record["schema_version"], "2") {
		return false, fmt.Errorf("recovery requires exact main dispatch or schedule and v2 journal")
	}
	if !JournalPosInt.MatchString(env["GITHUB_RUN_ID"]) || !JournalPosInt.MatchString(env["GITHUB_RUN_ATTEMPT"]) {
		return false, fmt.Errorf("invalid transaction identity")
	}
	raw, err := journalBoundedFile(env["GITHUB_EVENT_PATH"])
	if err != nil {
		return false, err
	}
	event, err := JournalParseJSON(raw)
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
		if JournalString(inputs["recovery_transaction"]) != tx {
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

func (o *Orchestrator) AuthorizePublication(bundle string, env map[string]string) (string, string, map[string]any, bool, error) {
	if env == nil {
		env = o.env
	}
	tx, hasTx := env["GEOSITE_PROMOTION_TRANSACTION"]
	if !hasTx {
		if env["GEOSITE_RECOVERY_MODE"] == "true" {
			return "", "", nil, false, fmt.Errorf("recovery requires transaction ID")
		}
		if err := o.RequireIdle(); err != nil {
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
	if activeTx != tx || env["GITHUB_REF"] != JournalMainRef || env["GEOSITE_ROLLING_ONLY"] != "true" ||
		env["GITHUB_SHA"] != JournalString(record["target_main"]) ||
		env["BUNDLE_SHA"] != JournalString(record["bundle_sha256"]) ||
		env["CANDIDATE_SHA"] != JournalString(record["dat_sha256"]) ||
		env["ROLLING_SHA"] != JournalString(record["rolling_sha256"]) {
		return "", "", nil, false, fmt.Errorf("publication identity mismatch")
	}
	recovering, err := o.recoveryContext(tx, record, env, false)
	if err != nil {
		return "", "", nil, false, err
	}
	if !recovering {
		if env["GITHUB_EVENT_NAME"] != JournalString(record["event"]) ||
			env["GITHUB_RUN_ID"] != JournalString(record["run_id"]) ||
			env["GITHUB_RUN_ATTEMPT"] != JournalString(record["run_attempt"]) {
			return "", "", nil, false, fmt.Errorf("publication identity mismatch")
		}
	}
	phase, err := o.Observe(record, nil)
	if err != nil {
		return "", "", nil, false, err
	}
	if phase != "BOTH_COMMITTED_UNVERIFIED" {
		return "", "", nil, false, fmt.Errorf("publication requires both exact target refs")
	}
	if err := o.verifyBundle(bundle, record); err != nil {
		return "", "", nil, false, err
	}
	activeCommit, ok, err := o.RemoteSHA(JournalActiveRef)
	if err != nil {
		return "", "", nil, false, err
	}
	if !ok || activeCommit != commit {
		return "", "", nil, false, fmt.Errorf("active journal changed")
	}
	return tx, commit, record, true, nil
}

func JournalManifestMap(bundle, expectedSHA string) (map[string]string, error) {
	entries, err := deliveryManifest(filepath.Join(bundle, JournalSealName), expectedSHA)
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

func (o *Orchestrator) deliverySnapshot(record map[string]any, bundle, repo string) (map[string]any, error) {
	if o.deliverySnapshotFn != nil {
		return o.deliverySnapshotFn(record, bundle, repo)
	}
	if !JournalRepoPattern.MatchString(repo) {
		return nil, fmt.Errorf("invalid repository")
	}
	tagCommit, ok, err := o.RemoteSHA(JournalRollingRef)
	if err != nil {
		return nil, err
	}
	if !ok || tagCommit != JournalString(record["target_main"]) {
		return nil, fmt.Errorf("rolling tag mismatch")
	}
	rawCommit, ok, err := o.RemoteSHA(JournalReleaseRef)
	if err != nil {
		return nil, err
	}
	if !ok || !officialOID.MatchString(rawCommit) {
		return nil, fmt.Errorf("invalid transaction identity")
	}
	entries, err := JournalManifestMap(bundle, JournalString(record["bundle_sha256"]))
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
	if err := o.remoteFetch(JournalReleaseRef); err != nil {
		return nil, err
	}
	afterRaw, ok, err := o.RemoteSHA(JournalReleaseRef)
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
		"tag_commit":     JournalString(record["target_main"]),
	}, nil
}

func (o *Orchestrator) CompleteActive(tx, bundle string) (string, error) {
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
	if !recovering && o.env["GITHUB_SHA"] != JournalString(record["base_main"]) {
		return "", fmt.Errorf("completion requires the initiating run")
	}
	env := CloneEnvMap(o.env)
	env["GITHUB_SHA"] = JournalString(record["target_main"])
	env["GEOSITE_PROMOTION_TRANSACTION"] = tx
	env["GEOSITE_ROLLING_ONLY"] = "true"
	env["BUNDLE_SHA"] = JournalString(record["bundle_sha256"])
	env["CANDIDATE_SHA"] = JournalString(record["dat_sha256"])
	env["ROLLING_SHA"] = JournalString(record["rolling_sha256"])

	aTx, aCommit, aRec, aOK, err := o.AuthorizePublication(bundle, env)
	if err != nil {
		return "", err
	}
	if !aOK || aTx != tx || aCommit != commit || !JournalCanonicalEqual(aRec, record) {
		return "", fmt.Errorf("completion identity changed")
	}
	repo := o.env["GITHUB_REPOSITORY"]
	before, err := o.deliverySnapshot(record, bundle, repo)
	if err != nil {
		return "", err
	}
	if journalVersion(record["schema_version"], "2") {
		base := JournalObject(record["release_baseline"])
		if !JournalCanonicalEqual(before["release_id"], base["release_id"]) {
			return "", fmt.Errorf("completion release ID changed")
		}
	}
	proactiveRepair := journalVersion(record["schema_version"], "2") && !recovering
	var repairBaseline map[string]string
	if proactiveRepair {
		base := JournalObject(record["release_baseline"])
		repairBaseline, err = journalInventory(base["assets"])
		if err != nil {
			return "", err
		}
	}
	counts, err := o.verifyDist(filepath.Join(bundle, JournalSealName), JournalString(record["bundle_sha256"]),
		repo, o.env["GITHUB_STEP_SUMMARY"], recovering || proactiveRepair, repairBaseline)
	if err != nil {
		return "", err
	}
	if counts["release"] != 43 || counts["cdn"] != 37 {
		return "", fmt.Errorf("incomplete delivery verification")
	}
	afterSnap, err := o.deliverySnapshot(record, bundle, repo)
	if err != nil {
		return "", err
	}
	if !JournalCanonicalEqual(afterSnap, before) {
		return "", fmt.Errorf("delivery refs or metadata changed")
	}
	aTx2, aCommit2, aRec2, aOK2, err := o.AuthorizePublication(bundle, env)
	if err != nil {
		return "", err
	}
	if !aOK2 || aTx2 != tx || aCommit2 != commit || !JournalCanonicalEqual(aRec2, record) {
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
	rawComp, err := JournalCanonicalBytes(completion)
	if err != nil {
		return "", err
	}
	ref := JournalCompletedPrefix + tx
	if _, exists, err := o.RemoteSHA(ref); err != nil {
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
	done := JournalString(doneAny)
	storedComp, err := o.Blob(done, "delivery.json")
	if err != nil || !bytes.Equal(storedComp, rawComp) {
		return "", fmt.Errorf("completion bytes changed")
	}
	phase, err := o.Observe(record, nil)
	if err != nil {
		return "", err
	}
	activeNow, activeOK, err := o.RemoteSHA(JournalActiveRef)
	if err != nil {
		return "", err
	}
	relNow, relOK, err := o.RemoteSHA(JournalReleaseRef)
	if err != nil {
		return "", err
	}
	tagNow, tagOK, err := o.RemoteSHA(JournalRollingRef)
	if err != nil {
		return "", err
	}
	if phase != "BOTH_COMMITTED_UNVERIFIED" || !activeOK || activeNow != commit ||
		!relOK || relNow != JournalString(before["release_commit"]) ||
		!tagOK || tagNow != JournalString(before["tag_commit"]) {
		return "", fmt.Errorf("refs changed before completion")
	}
	if _, err := journalRemoteRequest("remote-complete", map[string]any{
		"record": record, "tx": tx, "commit": commit, "done": done,
	}, o.git); err != nil {
		return "", wrapJournalRemoteErr(err)
	}
	doneNow, doneOK, err := o.RemoteSHA(ref)
	if err != nil {
		return "", err
	}
	_, activeStill, err := o.RemoteSHA(JournalActiveRef)
	if err != nil {
		return "", err
	}
	if !doneOK || doneNow != done || activeStill {
		return "", fmt.Errorf("completion not confirmed")
	}
	return done, nil
}

func (o *Orchestrator) releaseMetadata(repo string) (map[string]any, error) {
	if !JournalRepoPattern.MatchString(repo) {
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

func (o *Orchestrator) CaptureBaseline(rollingSHA, repo string) (map[string]any, error) {
	if o.captureBaselineFn != nil {
		return o.captureBaselineFn(rollingSHA, repo)
	}
	if repo == "" {
		repo = o.env["GITHUB_REPOSITORY"]
	}
	tag, tagOK, err := o.RemoteSHA(JournalRollingRef)
	if err != nil {
		return nil, err
	}
	raw, rawOK, err := o.RemoteSHA(JournalReleaseRef)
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
	if err := o.remoteFetch(JournalReleaseRef); err != nil {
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
	tagAfter, _, err := o.RemoteSHA(JournalRollingRef)
	if err != nil {
		return nil, err
	}
	rawAfter, _, err := o.RemoteSHA(JournalReleaseRef)
	if err != nil {
		return nil, err
	}
	if tagAfter != tag || rawAfter != raw || !JournalCanonicalEqual(latest["id"], baseline["release_id"]) || !maps.Equal(latestAssets, assets) {
		return nil, fmt.Errorf("rolling baseline changed during capture")
	}
	return baseline, nil
}

func (o *Orchestrator) restoreBundle(commit, tx, destination string) (map[string]any, error) {
	return o.readRecord(commit, tx, destination)
}

func (o *Orchestrator) classifyRelease(record map[string]any, candidate map[string]string, metadata map[string]any, tag, raw string) (map[string]any, error) {
	res, err := journalClassify(record, metadata, candidate, tag, raw)
	if err != nil {
		return nil, err
	}
	baseline := JournalObject(record["release_baseline"])
	baseRaw := JournalString(baseline["release_commit"])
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

func (o *Orchestrator) recoveryPreflight(tx, destination string) (map[string]any, error) {
	activeTx, commit, record, err := o.readActive()
	if err != nil {
		return nil, err
	}
	if activeTx != tx || !journalVersion(record["schema_version"], "2") {
		return nil, fmt.Errorf("active transaction identity or baseline mismatch")
	}
	phase, err := o.Observe(record, nil)
	if err != nil {
		return nil, err
	}
	if phase != "BOTH_COMMITTED_UNVERIFIED" {
		return nil, fmt.Errorf("production refs conflict or not committed")
	}
	if _, err := o.restoreBundle(commit, tx, destination); err != nil {
		return nil, err
	}
	candidate, err := JournalManifestMap(destination, JournalString(record["bundle_sha256"]))
	if err != nil {
		return nil, err
	}
	repo := o.env["GITHUB_REPOSITORY"]
	tag, _, err := o.RemoteSHA(JournalRollingRef)
	if err != nil {
		return nil, err
	}
	raw, rawOK, err := o.RemoteSHA(JournalReleaseRef)
	if err != nil {
		return nil, err
	}
	if !rawOK || !officialOID.MatchString(raw) {
		return nil, fmt.Errorf("invalid transaction identity")
	}
	if err := o.remoteFetch(JournalReleaseRef); err != nil {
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
	activeNow, activeOK, err := o.RemoteSHA(JournalActiveRef)
	if err != nil {
		return nil, err
	}
	phaseNow, err := o.Observe(record, nil)
	if err != nil {
		return nil, err
	}
	tagNow, _, err := o.RemoteSHA(JournalRollingRef)
	if err != nil {
		return nil, err
	}
	rawNow, _, err := o.RemoteSHA(JournalReleaseRef)
	if err != nil {
		return nil, err
	}
	if !activeOK || activeNow != commit || phaseNow != "BOTH_COMMITTED_UNVERIFIED" ||
		tagNow != tag || rawNow != raw ||
		!JournalCanonicalEqual(current["id"], metadata["id"]) || !maps.Equal(curAssets, metaAssets) {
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

func (o *Orchestrator) originReady(record map[string]any, candidate map[string]string, metadata, snapshot map[string]any) (bool, error) {
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return false, err
	}
	norm, err := JournalParseJSON(raw)
	if err != nil {
		return false, err
	}
	return journalOrigin(record, metadata, norm, candidate)
}

func (o *Orchestrator) RecoveryCheck(bundle, metadataPath string, env map[string]string) (map[string]any, error) {
	if o.recoveryCheckFn != nil {
		return o.recoveryCheckFn(bundle, metadataPath, env)
	}
	if env == nil {
		env = o.env
	}
	tx, commit, record, ok, err := o.AuthorizePublication(bundle, env)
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
	candidate, err := JournalManifestMap(bundle, JournalString(record["bundle_sha256"]))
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
		supplied, err := JournalParseJSON(rawSupplied)
		if err != nil {
			return nil, err
		}
		supAssets, err := journalAssets(supplied["assets"])
		if err != nil || !JournalCanonicalEqual(supplied["id"], metadata["id"]) || !maps.Equal(supAssets, metaAssets) {
			return nil, fmt.Errorf("publisher release snapshot changed")
		}
	}
	tag, _, err := o.RemoteSHA(JournalRollingRef)
	if err != nil {
		return nil, err
	}
	raw, rawOK, err := o.RemoteSHA(JournalReleaseRef)
	if err != nil {
		return nil, err
	}
	if !rawOK || !officialOID.MatchString(raw) {
		return nil, fmt.Errorf("invalid transaction identity")
	}
	if err := o.remoteFetch(JournalReleaseRef); err != nil {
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
	activeNow, activeOK, err := o.RemoteSHA(JournalActiveRef)
	if err != nil {
		return nil, err
	}
	phaseNow, err := o.Observe(record, nil)
	if err != nil {
		return nil, err
	}
	tagNow, _, err := o.RemoteSHA(JournalRollingRef)
	if err != nil {
		return nil, err
	}
	rawNow, _, err := o.RemoteSHA(JournalReleaseRef)
	if err != nil {
		return nil, err
	}
	if !activeOK || activeNow != commit || phaseNow != "BOTH_COMMITTED_UNVERIFIED" ||
		tagNow != tag || rawNow != raw ||
		!JournalCanonicalEqual(current["id"], metadata["id"]) || !maps.Equal(curAssets, metaAssets) ||
		JournalString(current["body"]) != JournalString(metadata["body"]) {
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

func (o *Orchestrator) resumePrepared(tx, commit string, record map[string]any) (string, string, error) {
	recovering, err := o.recoveryContext(tx, record, o.env, true)
	if err != nil {
		return "", "", err
	}
	if !recovering {
		return "", "", fmt.Errorf("explicit prepared recovery dispatch required")
	}
	if _, exists, err := o.RemoteSHA(JournalCompletedPrefix + tx); err != nil {
		return "", "", err
	} else if exists {
		return "", "", fmt.Errorf("completion marker already exists")
	}
	phase, err := o.Observe(record, nil)
	if err != nil {
		return "", "", err
	}
	if phase != "PREPARED" {
		return "", "", fmt.Errorf("prepared refs changed")
	}
	baseline, err := o.CaptureBaseline(JournalString(record["rolling_sha256"]), "")
	if err != nil {
		return "", "", err
	}
	if !JournalCanonicalEqual(baseline, record["release_baseline"]) {
		return "", "", fmt.Errorf("release baseline changed before prepared recovery")
	}
	aTx, aCommit, aRec, err := o.readActive()
	if err != nil {
		return "", "", err
	}
	if aTx != tx || aCommit != commit || !JournalCanonicalEqual(aRec, record) {
		return "", "", fmt.Errorf("active journal changed")
	}
	baseline2, err := o.CaptureBaseline(JournalString(record["rolling_sha256"]), "")
	if err != nil {
		return "", "", err
	}
	if !JournalCanonicalEqual(baseline2, baseline) {
		return "", "", fmt.Errorf("release baseline changed")
	}
	return o.commitPrepared(commit, record)
}

func (o *Orchestrator) CompletedRecord(tx string) (string, map[string]any, map[string]any, error) {
	if !liveSHA.MatchString(tx) {
		return "", nil, nil, fmt.Errorf("invalid transaction identity")
	}
	if _, active, err := o.RemoteSHA(JournalActiveRef); err != nil {
		return "", nil, nil, err
	} else if active {
		return "", nil, nil, fmt.Errorf("an active promotion exists")
	}
	commit, record, err := o.fetchRecord(tx)
	if err != nil {
		return "", nil, nil, err
	}
	ref := JournalCompletedPrefix + tx
	done, ok, err := o.RemoteSHA(ref)
	if err != nil {
		return "", nil, nil, err
	}
	if !ok || !officialOID.MatchString(done) {
		return "", nil, nil, fmt.Errorf("invalid transaction identity")
	}
	if err := o.remoteFetch(ref); err != nil {
		return "", nil, nil, err
	}
	doneAfter, ok, err := o.RemoteSHA(ref)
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
	proof := JournalObject(proofAny)
	doneFinal, doneOK, err := o.RemoteSHA(ref)
	if err != nil {
		return "", nil, nil, err
	}
	txFinal, txOK, err := o.RemoteSHA(JournalTransactionPrefix + tx)
	if err != nil {
		return "", nil, nil, err
	}
	_, activeStill, err := o.RemoteSHA(JournalActiveRef)
	if err != nil {
		return "", nil, nil, err
	}
	if !doneOK || doneFinal != done || !txOK || txFinal != commit || activeStill {
		return "", nil, nil, fmt.Errorf("completion refs changed")
	}
	return done, record, proof, nil
}

func (o *Orchestrator) confirmCompleted(tx string) (string, error) {
	done, record, proof, err := o.CompletedRecord(tx)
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
	phase, err := o.Observe(record, nil)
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
	if _, err := o.restoreBundle(JournalString(proof["journal_commit"]), tx, bundle); err != nil {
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
	if !JournalCanonicalEqual(snap1, expected) {
		return "", fmt.Errorf("completed delivery snapshot changed")
	}
	counts, err := o.verifyDist(filepath.Join(bundle, JournalSealName), JournalString(record["bundle_sha256"]),
		repo, o.env["GITHUB_STEP_SUMMARY"], false, nil)
	if err != nil {
		return "", err
	}
	if counts["release"] != 43 || counts["cdn"] != 37 {
		return "", fmt.Errorf("incomplete delivery verification")
	}
	snap2, err := o.deliverySnapshot(record, bundle, repo)
	if err != nil {
		return "", err
	}
	phase2, err := o.Observe(record, nil)
	if err != nil {
		return "", err
	}
	done2, rec2, proof2, err := o.CompletedRecord(tx)
	if err != nil {
		return "", err
	}
	if !JournalCanonicalEqual(snap2, expected) || phase2 != "BOTH_COMMITTED_UNVERIFIED" ||
		done2 != done || !JournalCanonicalEqual(rec2, record) || !JournalCanonicalEqual(proof2, proof) {
		return "", fmt.Errorf("completed delivery changed during verification")
	}
	fmt.Fprintf(o.stdout, "RECOVERY already verified %s completion=%s\n", tx, done)
	return done, nil
}

func (o *Orchestrator) resumeDelivery(tx, bundle, root string, env map[string]string) (string, error) {
	snap, err := o.RecoveryCheck(bundle, "", env)
	if err != nil {
		return "", err
	}
	if snap["origin_ready"] == true {
		fmt.Fprintln(o.stdout, "RECOVERY origin already matches; skip publisher, verify delivery again")
	} else {
		if err := o.runPublisher(bundle, root, env); err != nil {
			return "", err
		}
		recheck, err := o.RecoveryCheck(bundle, "", env)
		if err != nil {
			return "", err
		}
		if recheck["origin_ready"] != true {
			return "", fmt.Errorf("recovery origin not ready")
		}
	}
	return o.CompleteActive(tx, bundle)
}

func (o *Orchestrator) recoverActive(tx string) (string, bool, error) {
	if o.recoverActiveFn != nil {
		return o.recoverActiveFn(tx)
	}
	if !liveSHA.MatchString(tx) {
		return "", false, fmt.Errorf("invalid transaction identity")
	}
	_, active, err := o.RemoteSHA(JournalActiveRef)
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
	phase, err := o.Observe(record, nil)
	if err != nil {
		return "", false, err
	}
	head, err := o.GitOut("rev-parse", "HEAD")
	if err != nil {
		return "", false, err
	}
	if phase == "PREPARED" {
		if o.cwd != o.root || head != JournalString(record["base_main"]) {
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
	if _, exists, err := o.RemoteSHA(JournalCompletedPrefix + tx); err != nil {
		return "", false, err
	} else if exists {
		return "", false, fmt.Errorf("completion marker already exists")
	}
	if o.cwd != o.root || head != JournalString(record["target_main"]) {
		return "", false, fmt.Errorf("recovery must execute from the exact target main checkout")
	}
	env := CloneEnvMap(o.env)
	env["GEOSITE_PROMOTION_TRANSACTION"] = tx
	env["GEOSITE_ROLLING_ONLY"] = "true"
	env["BUNDLE_SHA"] = JournalString(record["bundle_sha256"])
	env["CANDIDATE_SHA"] = JournalString(record["dat_sha256"])
	env["ROLLING_SHA"] = JournalString(record["rolling_sha256"])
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

func (o *Orchestrator) RecoverScheduled() (string, error) {
	if o.env["GITHUB_EVENT_NAME"] != "schedule" || o.env["GITHUB_REF"] != JournalMainRef ||
		o.env["GEOSITE_RECOVERY_MODE"] != "true" || o.env["GEOSITE_SCHEDULE_RECOVERY"] != "true" ||
		o.env["RECOVERY_TRANSACTION_ID"] != "" {
		return "", fmt.Errorf("scheduled main recovery lane required")
	}
	if !JournalPosInt.MatchString(o.env["GITHUB_RUN_ID"]) || !JournalPosInt.MatchString(o.env["GITHUB_RUN_ATTEMPT"]) {
		return "", fmt.Errorf("invalid transaction identity")
	}
	raw, err := journalBoundedFile(o.env["GITHUB_EVENT_PATH"])
	if err != nil {
		return "", err
	}
	event, err := JournalParseJSON(raw)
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
	head, err := o.GitOut("rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	remoteMain, _, err := o.RemoteSHA(JournalMainRef)
	if err != nil {
		return "", err
	}
	if o.cwd != o.root || head != base || remoteMain != base {
		return "", fmt.Errorf("scheduled recovery requires exact current main checkout")
	}
	_, active, err := o.RemoteSHA(JournalActiveRef)
	if err != nil {
		return "", err
	}
	if !active {
		if err := o.RequireIdle(); err != nil {
			return "", err
		}
		remoteMain2, _, err := o.RemoteSHA(JournalMainRef)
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
	phase, err := o.Observe(record, nil)
	if err != nil {
		return "", err
	}
	if phase != "PREPARED" && phase != "BOTH_COMMITTED_UNVERIFIED" {
		return "", fmt.Errorf("conflicting active transaction; production writes blocked")
	}
	activeNow, activeOK, err := o.RemoteSHA(JournalActiveRef)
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
		phaseAfter, err := o.Observe(record, nil)
		if err != nil {
			return "", err
		}
		activeAfter, activeOK, err := o.RemoteSHA(JournalActiveRef)
		if err != nil {
			return "", err
		}
		if hasDone || phaseAfter != "BOTH_COMMITTED_UNVERIFIED" || !activeOK || activeAfter != commit {
			return "", fmt.Errorf("prepared recovery not confirmed")
		}
		return "refs_committed", nil
	}
	_, activeStill, err := o.RemoteSHA(JournalActiveRef)
	if err != nil {
		return "", err
	}
	compAfter, compOK, err := o.RemoteSHA(JournalCompletedPrefix + tx)
	if err != nil {
		return "", err
	}
	if !hasDone || activeStill || !compOK || compAfter != done {
		return "", fmt.Errorf("scheduled completion not confirmed")
	}
	return "delivery_verified", nil
}

// RecoverScheduledAutoComplete performs idempotent single-cycle self-healing
// for interrupted publications. When RecoverScheduled advances a PREPARED
// transaction to BOTH_COMMITTED_UNVERIFIED ("refs_committed"), it immediately
// restores the sealed bundle in an isolated detached worktree at target_main,
// resumes publication/CDN verification, and marks the transaction completed.
func (o *Orchestrator) RecoverScheduledAutoComplete() (string, error) {
	disp, err := o.RecoverScheduled()
	if err != nil || disp != "refs_committed" {
		return disp, err
	}
	tx, commit, record, err := o.readActive()
	if err != nil {
		return "", err
	}
	targetMain := JournalString(record["target_main"])
	if !officialOID.MatchString(targetMain) {
		return "", fmt.Errorf("invalid target_main for auto-complete recovery")
	}
	tmp, err := os.MkdirTemp("", "promotion-recovery-auto-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	work := filepath.Join(tmp, "worktree")
	if _, err := o.GitOut("worktree", "add", "--detach", work, targetMain); err != nil {
		return "", fmt.Errorf("create recovery worktree: %w", err)
	}
	defer func() {
		_, _ = o.GitOut("worktree", "remove", "--force", work)
	}()
	bundle := filepath.Join(tmp, "bundle")
	if _, err := o.restoreBundle(commit, tx, bundle); err != nil {
		return "", err
	}
	env := CloneEnvMap(o.env)
	env["GITHUB_SHA"] = targetMain
	env["RECOVERY_TRANSACTION_ID"] = tx
	env["GEOSITE_PROMOTION_TRANSACTION"] = tx
	env["GEOSITE_ROLLING_ONLY"] = "true"
	env["BUNDLE_SHA"] = JournalString(record["bundle_sha256"])
	env["CANDIDATE_SHA"] = JournalString(record["dat_sha256"])
	env["ROLLING_SHA"] = JournalString(record["rolling_sha256"])

	sub := *o
	sub.env = env
	sub.cwd = work
	sub.root = work
	sub.git = JournalGitInDir(work)

	done, err := sub.resumeDelivery(tx, bundle, work, env)
	if err != nil {
		return "", err
	}
	_, activeStill, err := o.RemoteSHA(JournalActiveRef)
	if err != nil {
		return "", err
	}
	compAfter, compOK, err := o.RemoteSHA(JournalCompletedPrefix + tx)
	if err != nil {
		return "", err
	}
	if activeStill || !compOK || compAfter != done {
		return "", fmt.Errorf("auto-complete recovery not confirmed")
	}
	fmt.Fprintf(o.stdout, "RECOVERY auto-completed %s completion=%s\n", tx, done)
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

// journalOrchestratorCLI handles direct CLI subcommands for promotion transaction orchestration.
func journalOrchestratorCLI(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: journal-release <guard|authorize-publication|recovery-preflight|recovery-check|recover|recover-scheduled> ...")
	}
	o, err := NewDefaultJournalOrchestrator()
	if err != nil {
		return err
	}
	mode := args[0]
	fs := flag.NewFlagSet("journal-release "+mode, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	txFlag := fs.String("transaction-id", "", "")
	metaFlag := fs.String("metadata", "", "")
	activateFlag := fs.Bool("activate", true, "")
	autoCompleteFlag := fs.Bool("auto-complete", false, "")
	if err := fs.Parse(journalFlagsFirst(args[1:])); err != nil {
		return err
	}
	rest := fs.Args()

	switch mode {
	case "guard":
		if err := o.RequireIdle(); err != nil {
			return err
		}
		fmt.Fprintln(o.stdout, "Promotion journal: no active transaction")
		return nil
	case "capture-baseline":
		if len(rest) != 1 || !liveSHA.MatchString(rest[0]) {
			return fmt.Errorf("capture-baseline requires a rolling SHA-256")
		}
		baseline, err := o.CaptureBaseline(rest[0], "")
		if err != nil {
			return err
		}
		return json.NewEncoder(o.stdout).Encode(baseline)
	case "prepare":
		if len(rest) != 1 {
			return fmt.Errorf("prepare requires a validated bundle directory")
		}
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, JournalMaxFileBytes+1))
		if err != nil || len(raw) == 0 || len(raw) > JournalMaxFileBytes {
			return fmt.Errorf("invalid transaction descriptor input")
		}
		record, err := JournalParseJSON(raw)
		if err != nil {
			return err
		}
		tx, commit, err := o.PersistPrepared(record, rest[0], *activateFlag)
		if err != nil {
			return err
		}
		return json.NewEncoder(o.stdout).Encode(map[string]string{"transaction_id": tx, "journal_commit": commit})
	case "apply-active":
		if len(rest) != 1 {
			return fmt.Errorf("apply-active requires a transaction ID")
		}
		mainCommit, stateCommit, err := o.ApplyActive(rest[0])
		if err != nil {
			return err
		}
		return json.NewEncoder(o.stdout).Encode(map[string]string{"target_main": mainCommit, "target_state": stateCommit})
	case "complete-active":
		if len(rest) != 2 {
			return fmt.Errorf("complete-active requires a transaction ID and bundle directory")
		}
		done, err := o.CompleteActive(rest[0], rest[1])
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
		var disp string
		if *autoCompleteFlag {
			disp, err = o.RecoverScheduledAutoComplete()
		} else {
			disp, err = o.RecoverScheduled()
		}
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
		res, err := o.RecoveryCheck(rest[0], *metaFlag, nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(o.stdout, JournalString(res["release_commit"]))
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
		if _, _, _, _, err := o.AuthorizePublication(rest[0], nil); err != nil {
			return err
		}
		fmt.Fprintln(o.stdout, "Promotion journal: publication authorized")
		return nil
	default:
		return fmt.Errorf("unknown journal orchestrator mode: %s", mode)
	}
}

func JournalCollectCyclePublicIPs(cycles []any) []any {
	seen := map[string]bool{}
	for _, c := range cycles {
		cm := JournalObject(c)
		if cm == nil {
			continue
		}
		for _, av := range JournalObject(cm["asns"]) {
			am := JournalObject(av)
			if am == nil {
				continue
			}
			for _, field := range []string{"ip", "exit_ip"} {
				s := JournalString(am[field])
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

// SetApplicationHooks lets the command bridge install the root-scoped
// transport and verification callbacks without exposing orchestrator state.
func (o *Orchestrator) SetApplicationHooks(env map[string]string, ghAPI func(string) (map[string]any, error), verifyDist func(string, string, string, string, bool, map[string]string) (map[string]int, error)) {
	if env != nil {
		o.env = CloneEnvMap(env)
	}
	if ghAPI != nil {
		o.ghAPI = ghAPI
	}
	if verifyDist != nil {
		o.verifyDist = verifyDist
	}
}

func (o *Orchestrator) SetDeliverySnapshotFn(fn func(map[string]any, string, string) (map[string]any, error)) {
	o.deliverySnapshotFn = fn
}

// Keep package-local names for the moved tests and internal implementation.
func journalCanonicalBytes(v any) ([]byte, error)           { return JournalCanonicalBytes(v) }
func journalCanonicalEqual(a, b any) bool                   { return JournalCanonicalEqual(a, b) }
func journalDecodeState(raw []byte) (map[string]any, error) { return JournalDecodeState(raw) }
func journalManifestMap(bundle, expected string) (map[string]string, error) {
	return JournalManifestMap(bundle, expected)
}
func journalMutationPaths(receipt map[string]any) ([]string, error) {
	return JournalMutationPaths(receipt)
}
func (o *Orchestrator) requireIdle() error { return o.RequireIdle() }
