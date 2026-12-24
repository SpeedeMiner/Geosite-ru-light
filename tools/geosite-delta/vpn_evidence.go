package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const vpnEvidenceVersion = 2

var vpnRunID = regexp.MustCompile(`^[1-9][0-9]*$`)
var vpnCommitID = regexp.MustCompile(`^[0-9a-f]{40}$`)
var vpnObservationTime = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
var vpnEvidenceFields = []string{"cohort", "type", "rule", "host", "url", "markers", "source"}
var vpnEvidenceIdentity = [][2]string{{"source_run", "GITHUB_RUN_ID"}, {"source_sha", "GITHUB_SHA"}, {"source_attempt", "GITHUB_RUN_ATTEMPT"}, {"event", "GITHUB_EVENT_NAME"}}

type vpnEvidenceBinding struct {
	Version  int    `json:"evidence_contract"`
	Batch    int    `json:"batch_index"`
	PlanSHA  string `json:"plan_sha256"`
	BatchSHA string `json:"batch_sha256"`
}
type vpnEvidenceBatch struct {
	Rows    []vpnTarget        `json:"rows"`
	Binding vpnEvidenceBinding `json:"binding"`
}
type vpnEvidencePlan struct {
	Batches       []vpnEvidenceBatch  `json:"batches"`
	SHA           string              `json:"plan_sha256"`
	RedirectRules map[string][]string `json:"redirect_rules"`
}

func vpnEvidenceInt(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	return i, err == nil
}
func vpnEvidenceIdentityCheck(m map[string]any, current bool) error {
	if n, ok := vpnEvidenceInt(m["evidence_contract"]); !ok || n != vpnEvidenceVersion {
		return fmt.Errorf("current VPN evidence contract required")
	}
	for _, key := range []string{"source_run", "source_attempt", "source_sha"} {
		s, ok := m[key].(string)
		re := vpnRunID
		if key == "source_sha" {
			re = vpnCommitID
		}
		if !ok || !re.MatchString(s) {
			return fmt.Errorf("invalid plan provenance: %s", key)
		}
	}
	switch m["event"] {
	case "schedule", "workflow_dispatch", "pull_request":
	default:
		return fmt.Errorf("invalid VPN plan event")
	}
	if current {
		for _, kv := range vpnEvidenceIdentity {
			if m[kv[0]] != os.Getenv(kv[1]) {
				return fmt.Errorf("plan does not belong to current CI run/attempt/event")
			}
		}
	}
	if m["canary_required"] != true || m["tls_trust_store_required"] != true {
		return fmt.Errorf("current plan must require canary and TLS trust evidence")
	}
	return nil
}

// The common writer emits canonical CRLF TSV. Accept equivalent legacy CSV
// quoting and line terminators too, without letting Go's CRLF normalization
// inside quoted fields hide a change to a bound field.
func vpnEvidenceTSV(raw []byte, rows []vpnTarget) error {
	bad := fmt.Errorf("batch TSV differs from effective manifest")
	if !utf8.Valid(raw) || bytes.HasPrefix(raw, []byte("\n")) || bytes.HasPrefix(raw, []byte("\r")) {
		return bad
	}
	// Match the producer/legacy reader's csv.field_size_limit, measured in
	// Unicode characters, including when the canonical byte fast path wins.
	for _, r := range rows {
		for _, v := range []string{r.Cohort, r.Type, r.Rule, r.Host, r.URL, r.Markers, r.Source} {
			if utf8.RuneCountInString(v) > 131072 {
				return bad
			}
		}
	}
	if bytes.Equal(raw, vpnBatchBytes(rows)) {
		return nil
	}
	// CSV's reader normalizes CRLF, including embedded CRLF. Preserve the
	// latter exactly by replacing embedded CRLF with CRCRLF before parsing.
	// Quotes are structural only at the start of a field; a doubled quote
	// within a quoted field does not change state.
	var fixed bytes.Buffer
	quoted, start := false, true
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if quoted && c == '\r' && i+1 < len(raw) && raw[i+1] == '\n' {
			fixed.WriteByte('\r')
		}
		// The historical reader also accepts a bare CR record delimiter.
		if !quoted && c == '\r' && (i+1 == len(raw) || raw[i+1] != '\n') {
			c = '\n'
		}
		fixed.WriteByte(c)
		if quoted {
			if c == '"' {
				if i+1 < len(raw) && raw[i+1] == '"' {
					i++
					fixed.WriteByte('"')
				} else {
					quoted = false
				}
			}
		} else if c == '"' && start {
			quoted = true
			start = false
		} else {
			start = c == '\t' || c == '\n'
		}
	}
	reader := csv.NewReader(&fixed)
	reader.Comma = '\t'
	reader.FieldsPerRecord = len(vpnEvidenceFields)
	header, err := reader.Read()
	if err != nil {
		return bad
	}
	for i, v := range vpnEvidenceFields {
		if header[i] != v {
			return bad
		}
	}
	for _, r := range rows {
		record, e := reader.Read()
		if e != nil {
			return bad
		}
		want := []string{r.Cohort, r.Type, r.Rule, r.Host, r.URL, r.Markers, r.Source}
		for i, v := range want {
			if record[i] != v {
				return bad
			}
		}
	}
	if _, err = reader.Read(); err != io.EOF {
		return bad
	}
	return nil
}

func vpnReadEvidencePlan(dir string, current bool) (vpnEvidencePlan, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return vpnEvidencePlan{}, err
	}
	out := vpnEvidencePlan{Batches: []vpnEvidenceBatch{}, SHA: fingerprintSHA(raw), RedirectRules: map[string][]string{}}
	var m map[string]any
	if !utf8.Valid(raw) || decodeStrictJSON(raw, &m) != nil {
		return out, fmt.Errorf("invalid effective manifest")
	}
	if err = vpnEvidenceIdentityCheck(m, current); err != nil {
		return out, err
	}
	count, ok := vpnEvidenceInt(m["batch_count"])
	if !ok || count < 0 || count > 256 {
		return out, fmt.Errorf("invalid batch count")
	}
	targets, ok := m["targets"].([]any)
	if !ok || !vpnValidBatchCount(len(targets), int(count)) {
		return out, fmt.Errorf("invalid effective plan size")
	}
	rows := make([]vpnTarget, 0, len(targets))
	seen := map[string]bool{}
	for _, v := range targets {
		row, ok := v.(map[string]any)
		if !ok {
			return out, fmt.Errorf("invalid VPN target")
		}
		var f [7]string
		for i, k := range vpnEvidenceFields {
			f[i], ok = row[k].(string)
			if !ok {
				return out, fmt.Errorf("invalid VPN target field %s", k)
			}
		}
		if seen[f[3]] {
			return out, fmt.Errorf("duplicate target")
		}
		seen[f[3]] = true
		rows = append(rows, vpnTarget{f[0], f[1], f[2], f[3], f[4], f[5], f[6]})
	}
	var batches [][]vpnTarget
	switch m["batch_policy"] {
	case vpnBalancedPolicy:
		batches, err = vpnBalancedBatches(rows, int(count))
	case nil:
		for i := 0; i < len(rows); i += vpnPlanBatchSize {
			batches = append(batches, rows[i:min(i+vpnPlanBatchSize, len(rows))])
		}
	default:
		return out, fmt.Errorf("unknown VPN batch policy")
	}
	if err != nil {
		return out, err
	}
	if v := m["redirect_rules_sha256"]; v != nil && v != "" && v != false {
		sha, ok := v.(string)
		if !ok {
			return out, fmt.Errorf("redirect rule snapshot digest mismatch")
		}
		data, e := os.ReadFile(filepath.Join(dir, "redirect-rules.txt"))
		if e != nil {
			return out, e
		}
		if fingerprintSHA(data) != sha {
			return out, fmt.Errorf("redirect rule snapshot digest mismatch")
		}
		if !utf8.Valid(data) {
			return out, fmt.Errorf("invalid redirect snapshot")
		}
		out.RedirectRules = map[string][]string{"domain": {}, "domain_suffix": {}}
		// The generated snapshot is ASCII and LF-terminated. Accept the
		// historical text line terminators without altering bound bytes.
		text := strings.ReplaceAll(strings.ReplaceAll(string(data), "\r\n", "\n"), "\r", "\n")
		if text != "" {
			for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
				kind, host, ok := strings.Cut(line, ":")
				if !ok || host == "" || (kind != "full" && kind != "domain") {
					return out, fmt.Errorf("invalid redirect snapshot")
				}
				key := "domain_suffix"
				if kind == "full" {
					key = "domain"
				}
				out.RedirectRules[key] = append(out.RedirectRules[key], host)
			}
		}
	}
	for i, batch := range batches {
		raw, e := os.ReadFile(filepath.Join(dir, fmt.Sprintf("batch-%03d.tsv", i)))
		if e != nil {
			return out, e
		}
		if e = vpnEvidenceTSV(raw, batch); e != nil {
			return out, e
		}
		out.Batches = append(out.Batches, vpnEvidenceBatch{batch, vpnEvidenceBinding{vpnEvidenceVersion, i, out.SHA, fingerprintSHA(raw)}})
	}
	return out, nil
}

// The producer still uses Python's independent ipaddress and canary checks.
// Match the public IPv4 contract (including shared space and multicast), with
// the two globally reachable protocol anycast exceptions in 192.0.0.0/24.
func vpnPublicExit(s string) bool {
	ip, err := netip.ParseAddr(s)
	if err != nil || !ip.Is4() || ip.String() != s || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	if s == "192.0.0.9" || s == "192.0.0.10" {
		return true
	}
	for _, p := range nonPublicASNPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

type vpnEnvelopeRequest struct {
	Binding  vpnEvidenceBinding        `json:"binding"`
	Identity map[string]string         `json:"identity"`
	Targets  []vpnTarget               `json:"targets"`
	Records  []map[string]any          `json:"records"`
	Receipts map[string]map[string]any `json:"receipts"`
}

func vpnEnvelopeError(r map[string]any, t vpnTarget, found bool, req vpnEnvelopeRequest) string {
	if !found || r["vpn_country"] != "RU" || r["asn_conflict"] != false || r["url"] != t.URL || r["type"] != t.Type {
		return "unverified/off-plan observation"
	}
	for _, k := range []string{"source_run", "source_sha", "source_attempt"} {
		if r[k] != req.Identity[k] {
			return "unverified/off-plan observation"
		}
	}
	b := req.Binding
	version, ok := vpnEvidenceInt(r["evidence_contract"])
	index, indexOK := vpnEvidenceInt(r["batch_index"])
	if !ok || version != int64(b.Version) || !indexOK || index != int64(b.Batch) || r["plan_sha256"] != b.PlanSHA || r["batch_sha256"] != b.BatchSHA {
		return "VPN evidence plan/batch binding mismatch"
	}
	if r["engine"] != "utls-chrome" || r["rule"] != t.Rule {
		return "unexpected evidence engine or exact rule"
	}
	asn, ok := vpnEvidenceInt(r["vpn_asn"])
	if !ok || asn <= 0 || asn > 4294967295 {
		return "invalid canonical ASN"
	}
	addr, ok := r["vpn_exit_ip"].(string)
	if !ok || !vpnPublicExit(addr) {
		return "invalid canonical public IPv4 exit"
	}
	count, ok := vpnEvidenceInt(r["verified_by_sources"])
	if !ok || count < 2 {
		return "invalid exit verification count"
	}
	stamp, ok := vpnEvidenceStamp(r["observed_at"])
	if !ok {
		return "invalid observation timestamp"
	}
	return vpnReceiptWindow(r, req, stamp)
}

func vpnEvidenceStamp(value any) (int64, bool) {
	stamp, ok := value.(string)
	if !ok || !vpnObservationTime.MatchString(stamp) || strings.HasPrefix(stamp, "0000-") {
		return 0, false
	}
	t, err := time.Parse("2006-01-02T15:04:05Z", stamp)
	return t.Unix(), err == nil
}

// Only receipt metadata and control timestamps cross the Go boundary. The
// collector still independently recomputes the canary verdicts from the full
// raw controls and validates the content-addressed canonical receipt bytes.
var vpnCanaryHosts = []string{"www.cbr.ru", "www.rambler.ru", "lenta.ru", "www.interfax.ru", "www.nalog.gov.ru"}

const vpnMaxReceiptSeconds = 120

func vpnReceiptWindow(r map[string]any, req vpnEnvelopeRequest, stamp int64) string {
	digest, ok := r["exit_receipt_sha256"].(string)
	receipt, found := req.Receipts[digest]
	if _, inline := r["canary"]; inline || !ok || !found {
		return "missing or invalid exit receipt reference"
	}
	b := req.Binding
	expected := map[string]any{"evidence_contract": json.Number(strconv.Itoa(b.Version)), "batch_index": json.Number(strconv.Itoa(b.Batch)), "plan_sha256": b.PlanSHA, "batch_sha256": b.BatchSHA}
	for _, key := range []string{"source_run", "source_sha", "source_attempt", "event"} {
		expected[key] = req.Identity[key]
	}
	for _, key := range []string{"vpn_asn", "vpn_exit_ip", "verified_by_sources"} {
		expected[key] = r[key]
	}
	if len(receipt) != len(expected)+2 {
		return "exit receipt identity mismatch"
	}
	for k, v := range expected {
		if receipt[k] != v {
			return "exit receipt identity mismatch"
		}
	}
	var bounds [2][2]int64
	for i, phase := range []string{"pre", "post"} {
		row, ok := receipt[phase].(map[string]any)
		if !ok || len(row) != 6 {
			return "invalid canary phase schema"
		}
		for _, k := range []string{"status", "passed", "controls", "raw", "started", "finished"} {
			if _, ok := row[k]; !ok {
				return "invalid canary phase schema"
			}
		}
		start, sOK := vpnEvidenceInt(row["started"])
		end, eOK := vpnEvidenceInt(row["finished"])
		if !sOK || !eOK || start <= 0 || end < start {
			return "invalid canary phase bounds"
		}
		raw, ok := row["raw"].(map[string]any)
		if !ok || len(raw) != len(vpnCanaryHosts) {
			return "incomplete raw canary partition"
		}
		for _, host := range vpnCanaryHosts {
			value, exists := raw[host]
			if !exists {
				return "incomplete raw canary partition"
			}
			obs, ok := value.(map[string]any)
			when, wOK := vpnEvidenceStamp(obs["observed_at"])
			if !ok || obs["host"] != host || !wOK || when < start || when > end {
				return "canary observation outside phase"
			}
		}
		bounds[i] = [2]int64{start, end}
	}
	pre, post := bounds[0], bounds[1]
	if pre[1] > post[0] || post[1]-pre[0] > vpnMaxReceiptSeconds {
		return "invalid exit observation window"
	}
	if stamp < pre[1] || stamp > post[0] {
		return "target observation outside canary window"
	}
	return ""
}

func vpnEnvelopeErrors(req vpnEnvelopeRequest) []string {
	targets := map[string]vpnTarget{}
	for _, t := range req.Targets {
		targets[t.Host] = t
	}
	out := make([]string, len(req.Records))
	for i, r := range req.Records {
		host, _ := r["host"].(string)
		t, ok := targets[host]
		out[i] = vpnEnvelopeError(r, t, ok, req)
	}
	return out
}

// Validate the partial report independently of the State writer. Omitted
// targets are membership only: never manufacture evidence for a lost shard.
func vpnOmittedTargets(report map[string]any) ([]map[string]any, error) {
	missing := []map[string]any{}
	v, exists := report["incomplete_shards"]
	if !exists {
		return missing, nil
	}
	shards, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("invalid incomplete shards")
	}
	if len(shards) == 0 {
		return missing, nil
	}
	total, totalOK := vpnEvidenceInt(report["targets"])
	count, countOK := vpnEvidenceInt(report["batch_count"])
	version, versionOK := vpnEvidenceInt(report["evidence_contract"])
	sha, shaOK := report["plan_sha256"].(string)
	rows, rowsOK := report["rows"].([]any)
	empty := func(key string) bool { a, ok := report[key].([]any); return ok && len(a) == 0 }
	if !versionOK || version != vpnEvidenceVersion || !shaOK || len(sha) != 64 || strings.Trim(sha, "0123456789abcdef") != "" || report["status"] != "warning" || !empty("errors") || !empty("skipped") || !totalOK || total <= 0 || !countOK || !vpnValidBatchCount(int(total), int(count)) || int64(len(shards)) >= count || !rowsOK || len(rows) == 0 {
		return nil, fmt.Errorf("invalid partial VPN report")
	}
	indices := map[int64]bool{}
	for _, v := range shards {
		shard, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid omitted shard partition")
		}
		i, iOK := vpnEvidenceInt(shard["batch_index"])
		targets, tOK := shard["targets"].([]any)
		if len(shard) != 2 || !iOK || i < 0 || i >= count || indices[i] || !tOK || len(targets) < 1 || len(targets) > vpnPlanBatchSize {
			return nil, fmt.Errorf("invalid omitted shard partition")
		}
		indices[i] = true
		for _, v := range targets {
			r, ok := v.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("invalid omitted target")
			}
			h, hOK := r["host"].(string)
			_, cOK := r["cohort"].(string)
			if len(r) != 3 || !hOK || !vpnValidHost(h) || compactDiscoveryTarget(h) || !cOK || (r["type"] != "full" && r["type"] != "domain") {
				return nil, fmt.Errorf("invalid omitted target")
			}
			missing = append(missing, r)
		}
	}
	names := map[string]bool{}
	add := func(r map[string]any) bool {
		h, ok := r["host"].(string)
		if !ok || names[h] {
			return false
		}
		names[h] = true
		return true
	}
	for _, v := range rows {
		r, ok := v.(map[string]any)
		if !ok || !add(r) {
			return nil, fmt.Errorf("invalid partial VPN target accounting")
		}
	}
	for _, r := range missing {
		if !add(r) {
			return nil, fmt.Errorf("invalid partial VPN target accounting")
		}
	}
	complete, cOK := vpnEvidenceInt(report["complete"])
	utls, uOK := vpnEvidenceInt(report["utls_complete"])
	if int64(len(names)) != total || !cOK || !uOK || complete != int64(len(rows)) || utls != complete {
		return nil, fmt.Errorf("invalid partial VPN target accounting")
	}
	return missing, nil
}

func vpnEvidenceCommand(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: vpn-evidence plan DIR [--current] | envelopes | omitted")
	}
	switch args[0] {
	case "observation-records":
		if len(args) != 2 {
			return fmt.Errorf("usage: vpn-evidence observation-records REGISTRY")
		}
		return vpnObservationRecordsCommand(args[1])
	case "collect":
		if len(args) != 2 {
			return fmt.Errorf("usage: vpn-evidence collect REGISTRY")
		}
		return vpnCollectCommand(args[1])
	case "shard":
		if len(args) != 1 {
			return fmt.Errorf("unexpected shard arguments")
		}
		return vpnShardCommand()
	case "receipt-write", "receipt-read":
		return vpnReceiptCommand(args)
	case "parking":
		return parkingFingerprintCommand(args[1:])
	case "parking-audit":
		return parkingAuditCommand(args[1:])
	case "registration":
		return registrationTransportCommand(args[1:])
	case "classify", "canary":
		if len(args) > 2 {
			return fmt.Errorf("unexpected classification arguments")
		}
		path := "data/parking-fingerprints.json"
		if len(args) == 2 {
			path = args[1]
		}
		return vpnClassifyCommand(args[0], path)
	case "plan":
		if len(args) != 2 && (len(args) != 3 || args[2] != "--current") {
			return fmt.Errorf("usage: vpn-evidence plan DIR [--current]")
		}
		p, err := vpnReadEvidencePlan(args[1], len(args) == 3)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(p)
	case "envelopes":
		if len(args) != 1 {
			return fmt.Errorf("usage: vpn-evidence envelopes")
		}
		var r vpnEnvelopeRequest
		if err := decodeStrictJSONReader(os.Stdin, &r); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(vpnEnvelopeErrors(r))
	case "omitted":
		if len(args) != 1 {
			return fmt.Errorf("usage: vpn-evidence omitted")
		}
		var r map[string]any
		if err := decodeStrictJSONReader(os.Stdin, &r); err != nil {
			return err
		}
		out, err := vpnOmittedTargets(r)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(out)
	}
	return fmt.Errorf("unknown VPN evidence operation %s", strconv.Quote(args[0]))
}
