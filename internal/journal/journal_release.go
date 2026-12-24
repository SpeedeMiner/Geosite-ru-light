package journal

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Historical baselines can contain retired rulesets, unlike a current seal.
var journalAsset = regexp.MustCompile(`^geosite_(?:[A-Z0-9]+(?:-[A-Z0-9]+)*\.(?:dat|srs|mrs)|RU\.dat\.sha256sum|RU_categories\.txt|RU_hydra_appended_categories\.txt|RU_new_sources\.txt|srs\.sha256sum|mrs\.sha256sum)$`)
var journalCDN = regexp.MustCompile(`^geosite_(?:[A-Z0-9]+(?:-[A-Z0-9]+)*\.(?:dat|srs|mrs)|mrs\.sha256sum)$`)
var journalPositive = regexp.MustCompile(`^[1-9][0-9]*$`)

func JournalString(v any) string         { s, _ := v.(string); return s }
func JournalObject(v any) map[string]any { m, _ := v.(map[string]any); return m }
func journalIsInt(v any) bool {
	n, ok := v.(json.Number)
	return ok && journalPositive.MatchString(string(n))
}
func journalVersion(v any, version string) bool {
	n, ok := v.(json.Number)
	return ok && string(n) == version
}
func JournalExactFields(m map[string]any, names ...string) bool {
	if len(m) != len(names) {
		return false
	}
	for _, n := range names {
		if _, ok := m[n]; !ok {
			return false
		}
	}
	return true
}
func journalAssets(v any) (map[string]string, error) {
	rows, ok := v.([]any)
	if !ok || len(rows) > 128 {
		return nil, fmt.Errorf("invalid rolling asset list")
	}
	out := map[string]string{}
	for _, r := range rows {
		row := JournalObject(r)
		name, d := JournalString(row["name"]), JournalString(row["digest"])
		if _, exists := out[name]; exists || !journalAsset.MatchString(name) {
			return nil, fmt.Errorf("unknown or duplicate rolling asset")
		}
		if !strings.HasPrefix(d, "sha256:") || !liveSHA.MatchString(strings.TrimPrefix(d, "sha256:")) {
			return nil, fmt.Errorf("unverified rolling asset digest")
		}
		out[name] = d[7:]
	}
	return out, nil
}
func journalInventory(v any) (map[string]string, error) {
	m := JournalObject(v)
	if m == nil {
		return nil, fmt.Errorf("invalid baseline assets")
	}
	out := map[string]string{}
	for n, v := range m {
		h := JournalString(v)
		if !journalAsset.MatchString(n) || !liveSHA.MatchString(h) {
			return nil, fmt.Errorf("invalid baseline assets")
		}
		out[n] = h
	}
	return out, nil
}
func journalBaseline(b map[string]any, rolling string) (map[string]string, error) {
	if !JournalExactFields(b, "release_id", "tag_commit", "release_commit", "assets") {
		return nil, fmt.Errorf("invalid release baseline")
	}
	if !journalIsInt(b["release_id"]) {
		return nil, fmt.Errorf("invalid release identity")
	}
	if !officialOID.MatchString(JournalString(b["tag_commit"])) || !officialOID.MatchString(JournalString(b["release_commit"])) {
		return nil, fmt.Errorf("invalid transaction identity")
	}
	a, e := journalInventory(b["assets"])
	if e != nil || len(a) < 5 || len(a) > 128 {
		return nil, fmt.Errorf("invalid baseline assets")
	}
	if a["geosite_RU.dat"] != rolling {
		return nil, fmt.Errorf("baseline DAT differs from rolling anchor")
	}
	for _, n := range []string{"geosite_RU.dat.sha256sum", "geosite_RU_categories.txt", "geosite_RU_hydra_appended_categories.txt", "geosite_RU_new_sources.txt"} {
		if _, ok := a[n]; !ok {
			return nil, fmt.Errorf("baseline core assets missing")
		}
	}
	return a, nil
}
func journalDescriptor(r map[string]any) error {
	fields := strings.Fields("schema_version phase base_main base_state target_main target_state bundle_sha256 dat_sha256 rolling_sha256 floor_sha256 receipt_sha256 cycle run_id run_attempt event")
	if journalVersion(r["schema_version"], "2") {
		fields = append(fields, "release_baseline")
	} else if !journalVersion(r["schema_version"], "1") {
		return fmt.Errorf("invalid journal descriptor")
	}
	if !JournalExactFields(r, fields...) || JournalString(r["phase"]) != "PREPARED" {
		return fmt.Errorf("invalid journal descriptor")
	}
	if journalVersion(r["schema_version"], "2") {
		if _, e := journalBaseline(JournalObject(r["release_baseline"]), JournalString(r["rolling_sha256"])); e != nil {
			return e
		}
	}
	cycle := JournalString(r["cycle"])
	t, e := time.Parse("2006-01-02", cycle)
	if e != nil || t.Year() < 1 || t.Format("2006-01-02") != cycle {
		return fmt.Errorf("invalid cycle")
	}
	for _, k := range []string{"run_id", "run_attempt"} {
		if !journalPositive.MatchString(JournalString(r[k])) {
			return fmt.Errorf("invalid transaction identity")
		}
	}
	event := JournalString(r["event"])
	if event != "schedule" && event != "workflow_dispatch" {
		return fmt.Errorf("invalid journal event")
	}
	for _, k := range []string{"base_main", "base_state", "target_main", "target_state"} {
		if !officialOID.MatchString(JournalString(r[k])) {
			return fmt.Errorf("invalid transaction identity")
		}
	}
	for _, k := range []string{"bundle_sha256", "dat_sha256", "rolling_sha256", "floor_sha256", "receipt_sha256"} {
		if !liveSHA.MatchString(JournalString(r[k])) {
			return fmt.Errorf("invalid transaction identity")
		}
	}
	return nil
}
func journalMetadata(m map[string]any) bool {
	draft, ok := m["draft"].(bool)
	pre, pok := m["prerelease"].(bool)
	return ok && pok && !draft && !pre && JournalString(m["tag_name"]) == "latest-optimized" && journalIsInt(m["id"])
}
func journalNotes(r, m map[string]any) bool {
	body := JournalString(m["body"])
	return strings.Contains(body, "- Source commit: [`"+JournalString(r["target_main"])+"`]") && strings.Contains(body, "- DAT SHA-256: `"+JournalString(r["dat_sha256"])+"`")
}
func journalRuntime(a map[string]string) map[string]string {
	out := map[string]string{}
	for n, h := range a {
		if journalCDN.MatchString(n) {
			out[n] = h
		}
	}
	return out
}
func journalClassify(r, m map[string]any, candidate map[string]string, tag, raw string) (map[string]any, error) {
	if !journalVersion(r["schema_version"], "2") {
		return nil, fmt.Errorf("recovery requires pinned release baseline")
	}
	b := JournalObject(r["release_baseline"])
	old, e := journalBaseline(b, JournalString(r["rolling_sha256"]))
	if e != nil {
		return nil, e
	}
	if !journalIsInt(m["id"]) || m["id"] != b["release_id"] {
		return nil, fmt.Errorf("rolling release ID changed")
	}
	if tag != JournalString(b["tag_commit"]) && tag != JournalString(r["target_main"]) {
		return nil, fmt.Errorf("rolling tag conflict")
	}
	if !officialOID.MatchString(raw) {
		return nil, fmt.Errorf("invalid transaction identity")
	}
	actual, e := journalAssets(m["assets"])
	if e != nil {
		return nil, e
	}
	if candidate["geosite_RU.dat"] != JournalString(r["dat_sha256"]) {
		return nil, fmt.Errorf("candidate DAT mismatch")
	}
	for n, h := range actual {
		if h != old[n] && h != candidate[n] {
			return nil, fmt.Errorf("third-version or unexpected rolling asset: %s", n)
		}
	}
	missing, replace, obsolete := []string{}, []string{}, []string{}
	for n, h := range candidate {
		a, ok := actual[n]
		if !ok {
			missing = append(missing, n)
		} else if h != a {
			replace = append(replace, n)
		}
	}
	for n := range actual {
		if _, ok := candidate[n]; !ok {
			if !journalCDN.MatchString(n) || (!strings.HasSuffix(n, ".srs") && !strings.HasSuffix(n, ".mrs")) {
				return nil, fmt.Errorf("unexpected obsolete non-ruleset asset")
			}
			obsolete = append(obsolete, n)
		}
	}
	slices.Sort(missing)
	slices.Sort(replace)
	slices.Sort(obsolete)
	return map[string]any{"missing": missing, "replace": replace, "obsolete": obsolete, "dat_missing": slices.Contains(missing, "geosite_RU.dat"), "release_id": b["release_id"], "tag_commit": tag, "release_commit": raw}, nil
}
func journalOrigin(r, m, s map[string]any, candidate map[string]string) (bool, error) {
	for _, k := range []string{"missing", "replace", "obsolete"} {
		a, ok := s[k].([]any)
		if !ok {
			return false, fmt.Errorf("invalid recovery snapshot")
		}
		if len(a) > 0 {
			return false, nil
		}
	}
	if JournalString(s["tag_commit"]) != JournalString(r["target_main"]) {
		return false, nil
	}
	b := JournalObject(r["release_baseline"])
	if JournalString(s["release_commit"]) == JournalString(b["release_commit"]) {
		old, e := journalInventory(b["assets"])
		if e != nil {
			return false, e
		}
		if !maps.Equal(journalRuntime(old), journalRuntime(candidate)) {
			return false, nil
		}
	}
	return journalNotes(r, m), nil
}
func journalReleaseRequest(mode string, q map[string]any) (any, error) {
	r, m := JournalObject(q["record"]), JournalObject(q["metadata"])
	switch mode {
	case "remote-ref", "remote-fetch", "remote-phase", "remote-Observe", "remote-prepare", "remote-apply", "remote-complete":
		return journalRemoteRequest(mode, q, JournalGitCommand)
	case "evidence-plan", "evidence-cycle", "evidence-streak", "evidence-reasons", "evidence-eligibility", "evidence-legacy":
		return JournalAdmissionRequest(mode, q), nil
	case "evidence-parking", "evidence-closure", "evidence-recovery":
		return journalLifecycleRequest(mode, q)
	case "evidence-scope":
		return JournalParkingScopeEvidence(JournalString(q["host"]), JournalString(q["cycle_key"]),
			vpnAdmissionText(q["run_id"]), JournalObject(q["scope"])), nil
	case "receipt-history":
		return JournalReceiptHistory(q)
	case "receipt-target":
		return journalReceiptTarget(q)
	case "receipt-transition":
		return JournalReceiptTransition(q)
	case "receipt-mutation":
		return JournalReceiptMutation(q)
	case "descriptor":
		return true, journalDescriptor(r)
	case "baseline":
		_, e := journalBaseline(JournalObject(q["baseline"]), JournalString(q["rolling"]))
		return true, e
	case "assets":
		return journalAssets(m["assets"])
	case "metadata":
		if !journalMetadata(m) {
			return nil, fmt.Errorf("invalid rolling release metadata")
		}
		return true, nil
	case "classify", "origin", "snapshot":
		candidate, e := journalInventory(q["candidate"])
		if e != nil {
			return nil, e
		}
		switch mode {
		case "classify":
			return journalClassify(r, m, candidate, JournalString(q["tag"]), JournalString(q["raw"]))
		case "origin":
			return journalOrigin(r, m, JournalObject(q["snapshot"]), candidate)
		case "snapshot":
			if !journalMetadata(m) || !journalNotes(r, m) {
				return nil, fmt.Errorf("rolling metadata mismatch")
			}
			rows, ok := m["assets"].([]any)
			if !ok || len(rows) != len(candidate) {
				return nil, fmt.Errorf("rolling asset set mismatch")
			}
			actual, e := journalAssets(rows)
			if e != nil || !maps.Equal(actual, candidate) {
				return nil, fmt.Errorf("rolling asset digest mismatch")
			}
			return true, nil
		}
	}
	return journalObjectRequest(mode, q, JournalGitCommand)
}
func JournalReleaseCommand(args []string) error {
	if len(args) > 0 {
		if args[0] == "promotion-target" {
			if len(args) != 1 {
				return fmt.Errorf("invalid promotion target command")
			}
			return promotionTargetCommand(os.Stdin, os.Stdout, JournalGitCommand)
		}
		if args[0] == "state-transaction" {
			if len(args) != 1 {
				return fmt.Errorf("invalid State transaction command")
			}
			return stateTransactionCommand(os.Stdin, os.Stdout, JournalGitCommand)
		}
		switch args[0] {
		case "guard", "capture-baseline", "prepare", "apply-active", "complete-active", "authorize-publication", "recovery-preflight", "recovery-check", "recover", "recover-scheduled":
			return journalOrchestratorCLI(args)
		}
		if strings.HasPrefix(args[0], "state-") {
			return journalStateCommand(args, os.Stdin, os.Stdout, JournalGitCommand)
		}
	}
	if len(args) != 1 {
		return fmt.Errorf("usage: journal-release MODE")
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, stateCodecMax+1))
	if e != nil {
		return e
	}
	q, e := stateCodecParse(raw)
	if e != nil {
		return e
	}
	out, e := journalReleaseRequest(args[0], q)
	if e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
