package vpntunnel

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
)

const vpnEvidenceVersion = 2
const vpnBalancedPolicy = "balanced-contiguous-v1"

var vpnMeasureTestPlans = map[string]EvidencePlan{}

func wave1RepoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate repository root")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "../.."))
}

func testMeasureDeps(deps vpnMeasureDeps) vpnMeasureDeps {
	if deps.readPlan == nil {
		deps.readPlan = func(dir string, _ bool) (EvidencePlan, error) {
			plan, ok := vpnMeasureTestPlans[dir]
			if !ok {
				return EvidencePlan{}, fmt.Errorf("missing test plan %s", dir)
			}
			return plan, nil
		}
	}
	if deps.runtime.ValidHost == nil {
		deps.runtime.ValidHost = vpnValidHost
	}
	if deps.runtime.CanaryHosts == nil {
		deps.runtime.CanaryHosts = append([]string(nil), testCanaryHosts...)
	}
	if deps.evaluateCanary == nil {
		deps.evaluateCanary = vpnReceiptEvaluate
	}
	if deps.buildRecords == nil {
		deps.buildRecords = func(input map[string]any) (map[string]any, error) {
			rows, _ := input["observations"].([]vpnAdmissionRow)
			return map[string]any{"records": rows, "answered": len(rows)}, nil
		}
	}
	return deps
}

type vpnTarget struct {
	Cohort, Type, Rule, Host, URL, Markers, Source string
}

func fingerprintSHA(raw []byte) string { return common.SHA256Hex(raw) }

func vpnBatchBytes(rows []vpnTarget) []byte {
	var b strings.Builder
	write := func(fields []string) {
		b.WriteString(strings.Join(fields, "\t"))
		b.WriteString("\r\n")
	}
	write([]string{"cohort", "type", "rule", "host", "url", "markers", "source"})
	for _, row := range rows {
		write([]string{row.Cohort, row.Type, row.Rule, row.Host, row.URL, row.Markers, row.Source})
	}
	return []byte(b.String())
}

func TestVPNMeasureVerifyExitConsensus(t *testing.T) {
	type metadata struct {
		ip, country string
		asn         int
	}
	ru := metadata{"1.2.3.4", "RU", 1234}
	for _, tc := range []struct {
		name             string
		metadata         []metadata
		ripe             int
		wantOK, conflict bool
	}{
		{"none", nil, 1234, false, false},
		{"one plus RIPE", []metadata{ru}, 1234, false, false},
		{"country conflict", []metadata{ru, {"1.2.3.4", "DE", 1234}}, 1234, false, false},
		{"IP conflict", []metadata{ru, {"5.6.7.8", "RU", 1234}}, 1234, false, false},
		{"ASN conflict", []metadata{ru, {"1.2.3.4", "RU", 5678}}, 1234, false, true},
		{"missing metadata ASN", []metadata{ru, {"1.2.3.4", "RU", 0}}, 1234, true, false},
		{"RIPE conflict", []metadata{ru, ru}, 5678, false, true},
		{"RIPE only ASN", []metadata{{"1.2.3.4", "RU", 0}, {"1.2.3.4", "RU", 0}}, 1234, true, false},
		{"no ASN", []metadata{{"1.2.3.4", "RU", 0}, {"1.2.3.4", "RU", 0}}, 0, false, false},
		{"third source conflict", []metadata{ru, ru, {"5.6.7.8", "RU", 1234}}, 1234, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			endpoints := []string{"https://ipinfo.io/json", "https://4.ident.me/json", "https://ipleak.net/json/"}
			info, err := vpnMeasureVerifyExitWith(context.Background(), func(_ context.Context, url string) (map[string]any, error) {
				for i, ep := range endpoints {
					if url == ep {
						if i >= len(tc.metadata) {
							return nil, errors.New("unavailable")
						}
						m := tc.metadata[i]
						return map[string]any{"ip": m.ip, "country": m.country, "asn": json.Number(fmt.Sprint(m.asn))}, nil
					}
				}
				if strings.Contains(url, "stat.ripe.net") && tc.ripe > 0 {
					return map[string]any{"data": map[string]any{"asns": []any{json.Number(fmt.Sprint(tc.ripe))}}}, nil
				}
				return nil, errors.New("unavailable")
			})
			if (err == nil) != tc.wantOK || info.ASNConflict != tc.conflict {
				t.Fatalf("info=%+v err=%v", info, err)
			}
			if tc.wantOK && (info.VerifiedBySources != 2 || info.ASN != 1234 || info.Country != "RU") {
				t.Fatalf("unexpected consensus: %+v", info)
			}
		})
	}
}

func TestVPNMeasureParseMetadataPayloadRealShapes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload map[string]any
		asn     int
		org     string
	}{
		{"ipinfo.io", map[string]any{"ip": "90.154.72.166", "country": "RU", "org": "AS12389 PJSC Rostelecom"}, 12389, "PJSC Rostelecom"},
		{"4.ident.me", map[string]any{"ip": "90.154.72.166", "cc": "RU", "asn": json.Number("12389"), "aso": "PJSC Rostelecom"}, 12389, "PJSC Rostelecom"},
		{"ipleak.net", map[string]any{"ip": "90.154.72.166", "country_code": "RU", "as_number": json.Number("12389"), "isp_name": "PJSC Rostelecom"}, 12389, "PJSC Rostelecom"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ip, country, asn, org, ok := vpnMeasureParseMetadataPayload(tc.payload)
			if !ok || ip != "90.154.72.166" || country != "RU" || asn != tc.asn || org != tc.org {
				t.Fatalf("got ip=%q country=%q asn=%d org=%q ok=%v", ip, country, asn, org, ok)
			}
		})
	}
}

func TestVPNMeasureScheduledBindingAndBounds(t *testing.T) {
	for _, event := range []string{"schedule", "workflow_dispatch"} {
		t.Run(event, func(t *testing.T) {
			dir, batch, _ := vpnMeasureTestPlan(t, []string{"service-one.example.com"})
			path := filepath.Join(dir, "manifest.json")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var manifest map[string]any
			if err := json.Unmarshal(raw, &manifest); err != nil {
				t.Fatal(err)
			}
			manifest["event"] = event
			manifest["cycle_key"] = "2026-12-20"
			raw, err = json.Marshal(manifest)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			plan := vpnMeasureTestPlans[dir]
			plan.SHA = fingerprintSHA(raw)
			for i := range plan.Batches {
				plan.Batches[i].Binding.PlanSHA = plan.SHA
			}
			vpnMeasureTestPlans[dir] = plan
			t.Setenv("GITHUB_EVENT_NAME", event)
			t.Setenv("VPN_PLAN_SHA256", fingerprintSHA(raw))
			t.Setenv("VPN_RESERVED_STATE_TIP", strings.Repeat("a", 40))
			t.Setenv("UTLS_PROBE", "mock")
			t.Setenv("UTLS_RU_PREFIXES", "mock")
			now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
			reached := false
			deps := vpnMeasureDeps{
				now: func() time.Time { return now },
				requireNamespace: func() error {
					reached = true
					return errors.New("namespace sentinel")
				},
			}
			args := []string{batch, "inventory.tsv", "unused", filepath.Join(dir, "out")}
			if err := vpnMeasureRun(args, testMeasureDeps(deps)); err == nil || !reached {
				t.Fatalf("valid binding did not reach namespace: %v", err)
			}
			for _, tc := range []struct {
				tip, sha string
				now      time.Time
			}{
				{"", fingerprintSHA(raw), now},
				{strings.Repeat("g", 40), fingerprintSHA(raw), now},
				{strings.Repeat("a", 40), "", now},
				{strings.Repeat("a", 40), strings.Repeat("0", 64), now},
				{strings.Repeat("a", 40), fingerprintSHA(raw), time.Date(2026, 12, 20, 23, 50, 0, 0, time.UTC)},
				{strings.Repeat("a", 40), fingerprintSHA(raw), now.Add(24 * time.Hour)},
			} {
				t.Setenv("VPN_RESERVED_STATE_TIP", tc.tip)
				t.Setenv("VPN_PLAN_SHA256", tc.sha)
				now = tc.now
				reached = false
				if err := vpnMeasureRun(args, testMeasureDeps(deps)); err == nil || reached {
					t.Fatalf("invalid binding reached namespace: %+v, err=%v", tc, err)
				}
			}
			for _, flags := range [][]string{{"--attempts", "7"}, {"--exits", "7"}} {
				if err := vpnMeasureRun(append(append([]string{}, args...), flags...), testMeasureDeps(deps)); err == nil {
					t.Fatalf("accepted invalid flags %v", flags)
				}
			}
		})
	}
}

func vpnMeasureTestCatalog(t *testing.T, entries [][2]string) string {
	t.Helper()
	cfg := "remote vpn.example.org 443\nproto tcp4-client\ncipher AES-256-CBC\n<ca>\n-----BEGIN CERTIFICATE-----\nabc\n</ca>\n"
	enc := base64.StdEncoding.EncodeToString([]byte(cfg))
	var b strings.Builder
	b.WriteString("#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,OpenVPN_ConfigData_Base64\n")
	for i, e := range entries {
		score := 1000 - i*10
		fmt.Fprintf(&b, "%s,%s,%d,10,5000000,Russian Federation,RU,5,10000,%s\n", e[0], e[1], score, enc)
	}
	return b.String()
}

func vpnMeasureTestPlan(t *testing.T, hosts []string) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	rows := make([]vpnTarget, 0, len(hosts))
	targets := make([]map[string]any, 0, len(hosts))
	for _, h := range hosts {
		r := vpnTarget{
			Cohort:  "research",
			Type:    "full",
			Rule:    "full:" + h,
			Host:    h,
			URL:     "https://" + h + "/",
			Markers: "test",
			Source:  "unit-test",
		}
		rows = append(rows, r)
		targets = append(targets, map[string]any{
			"cohort":  r.Cohort,
			"type":    r.Type,
			"rule":    r.Rule,
			"host":    r.Host,
			"url":     r.URL,
			"markers": r.Markers,
			"source":  r.Source,
		})
	}
	batchPath := filepath.Join(dir, "batch-000.tsv")
	if err := os.WriteFile(batchPath, vpnBatchBytes(rows), 0600); err != nil {
		t.Fatal(err)
	}
	runID := "123456"
	attempt := "1"
	sha := strings.Repeat("a", 40)
	event := "pull_request"
	t.Setenv("GITHUB_RUN_ID", runID)
	t.Setenv("GITHUB_RUN_ATTEMPT", attempt)
	t.Setenv("GITHUB_SHA", sha)
	t.Setenv("GITHUB_EVENT_NAME", event)

	manifest := map[string]any{
		"evidence_contract":        vpnEvidenceVersion,
		"source_run":               runID,
		"source_attempt":           attempt,
		"source_sha":               sha,
		"event":                    event,
		"canary_required":          true,
		"tls_trust_store_required": true,
		"batch_policy":             vpnBalancedPolicy,
		"batch_count":              1,
		"targets":                  targets,
	}
	manifestRaw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	manifestRaw = append(manifestRaw, '\n')
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifestRaw, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(manifestRaw)
	planSHA := hex.EncodeToString(sum[:])
	t.Setenv("VPN_PLAN_SHA256", planSHA)
	batchSum := sha256.Sum256(vpnBatchBytes(rows))
	planRows := make([]MeasureTarget, 0, len(rows))
	for _, row := range rows {
		planRows = append(planRows, MeasureTarget{Host: row.Host, URL: row.URL, Rule: row.Rule, Type: row.Type})
	}
	vpnMeasureTestPlans[dir] = EvidencePlan{SHA: planSHA, Batches: []EvidenceBatch{{Rows: planRows, Binding: EvidenceBinding{Version: vpnEvidenceVersion, Batch: 0, PlanSHA: planSHA, BatchSHA: hex.EncodeToString(batchSum[:])}}}}
	return dir, batchPath, planSHA
}

func vpnMeasureMockObs(host string, ts time.Time) map[string]any {
	return map[string]any{
		"host":        host,
		"final_url":   "https://" + host + "/",
		"observed_at": ts.UTC().Format("2006-01-02T15:04:05Z"),
		"hops": []any{
			map[string]any{
				"url":             "https://" + host + "/",
				"ipv4":            []any{"91.200.12.10"},
				"ip":              "91.200.12.10",
				"tcp":             true,
				"tls":             true,
				"tls_verified":    true,
				"tls_trust_store": "system",
				"alpn":            "h2",
				"http":            json.Number("200"),
				"title":           "Example Russian Service",
				"body_sample":     "<html><body>Welcome to Example Russian Service content</body></html>",
				"headers":         map[string]any{"content-type": "text/html; charset=utf-8"},
			},
		},
	}
}

func TestVPNMeasureOrchestrationAndCollectCompatibility(t *testing.T) {
	root := wave1RepoRoot(t)
	_, batchPath, _ := vpnMeasureTestPlan(t, []string{"service-one.example.com", "service-two.example.com"})
	invPath := filepath.Join(t.TempDir(), "inventory.tsv")
	csv := vpnMeasureTestCatalog(t, [][2]string{
		{"vpn1", "91.200.11.1"},
		{"vpn2", "91.200.12.1"},
		{"vpn3", "91.200.13.1"},
	})
	if err := os.WriteFile(invPath, []byte("category\tprefix\nru\t91.200.12.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	resultsDir := t.TempDir()
	shardDir := filepath.Join(resultsDir, "weekly-vpn-shard-0")
	outDir := filepath.Join(shardDir, "reports", "main")
	metricsPath := filepath.Join(shardDir, "metrics", "pipeline-operation-counts.jsonl")

	t.Setenv("UTLS_PROBE", "/mock/utls-probe")
	t.Setenv("UTLS_RU_PREFIXES", "/mock/prefixes.txt")
	t.Setenv("VPN_OPERATION_METRICS", metricsPath)

	var fwEnterCount, fwRestoreCount, tunnelStopCount int32
	baseTime := time.Now().UTC()
	var tick int64
	nextTime := func() time.Time {
		n := atomic.AddInt64(&tick, 1)
		return baseTime.Add(time.Duration(n) * time.Second)
	}

	attemptIdx := 0
	exits := []vpnMeasureExitInfo{
		{IP: "91.200.11.1", ASN: 1001, Country: "RU", Org: "Degraded ISP", VerifiedBySources: 2},
		{IP: "91.200.12.1", ASN: 2001, Country: "RU", Org: "Good ISP One", VerifiedBySources: 3},
		{IP: "91.200.13.1", ASN: 2002, Country: "RU", Org: "Good ISP Two", VerifiedBySources: 3},
	}

	deps := vpnMeasureDeps{
		requireNamespace: func() error { return nil },
		fetchCatalog:     func(context.Context) (string, error) { return csv, nil },
		firewallEnter: func(_, _, _ string, _ int) error {
			atomic.AddInt32(&fwEnterCount, 1)
			return nil
		},
		firewallRestore: func(_ string) error {
			atomic.AddInt32(&fwRestoreCount, 1)
			return nil
		},
		startTunnel: func(_ context.Context, _, logPath, _ string, _ time.Duration) (string, func(), error) {
			_ = os.WriteFile(logPath, []byte("Initialization Sequence Completed\n"), 0600)
			cur := attemptIdx
			attemptIdx++
			return fmt.Sprintf("tun%d", cur), func() {
				atomic.AddInt32(&tunnelStopCount, 1)
			}, nil
		},
		verifyExit: func(_ context.Context, tun string) (vpnMeasureExitInfo, error) {
			switch tun {
			case "tun0":
				return exits[0], nil
			case "tun1":
				return exits[1], nil
			case "tun2":
				return exits[2], nil
			default:
				return vpnMeasureExitInfo{}, errors.New("unexpected tun")
			}
		},
		probeHealth: func(_ context.Context, _, tun string) (bool, map[string]any) {
			if tun == "tun0" {
				return false, map[string]any{"healthy": false}
			}
			return true, map[string]any{"healthy": true, "ru_https": true, "global_https": true, "doh": true}
		},
		probeNames: func(_ context.Context, _, _, _, _ string, names []string, _ bool) (map[string]map[string]any, map[string]any, error) {
			ts := nextTime()
			out := make(map[string]map[string]any, len(names))
			for _, n := range names {
				out[n] = vpnMeasureMockObs(n, ts)
			}
			return out, map[string]any{"dns_queries": len(names), "https_requests": len(names)}, nil
		},
		parkingRegPath: filepath.Join(root, "data", "parking-fingerprints.json"),
		now:            nextTime,
	}
	var discoveryDeadline time.Time
	checkDiscovery := func(ctx context.Context) {
		t.Helper()
		d, ok := ctx.Deadline()
		if !ok || ctx.Err() != nil {
			t.Fatal("discovery lacks an active deadline")
		}
		if discoveryDeadline.IsZero() {
			discoveryDeadline = d
		} else if !d.Equal(discoveryDeadline) {
			t.Fatal("discovery deadlines differ")
		}
	}
	deps.fetchCatalog = func(ctx context.Context) (string, error) {
		checkDiscovery(ctx)
		return csv, nil
	}
	deps.fetchVPNObratno = func(ctx context.Context, _ int) ([]vpnTunnelServer, error) {
		checkDiscovery(ctx)
		return nil, nil
	}
	startTunnel := deps.startTunnel
	deps.startTunnel = func(ctx context.Context, config, log, ready string, timeout time.Duration) (string, func(), error) {
		d, ok := ctx.Deadline()
		latest := baseTime.Add(time.Duration(atomic.LoadInt64(&tick)+120) * time.Second)
		if !ok || ctx.Err() != nil || d.After(discoveryDeadline) || d.After(latest) {
			t.Fatal("invalid attempt deadline")
		}
		return startTunnel(ctx, config, log, ready, timeout)
	}

	args := []string{batchPath, invPath, "/unused/upstream", outDir, "--exits", "2", "--attempts", "6", "--connect-timeout", "10"}
	if err := vpnMeasureRun(args, testMeasureDeps(deps)); err != nil {
		t.Fatalf("vpnMeasureRun failed: %v", err)
	}
	if fwEnterCount != 3 || fwRestoreCount != 3 || tunnelStopCount != 3 {
		t.Fatalf("resource cleanup mismatch: fwEnter=%d fwRestore=%d tunnelStop=%d", fwEnterCount, fwRestoreCount, tunnelStopCount)
	}
	summaryRaw, err := os.ReadFile(filepath.Join(outDir, "vpn_gate_summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	var summary map[string]any
	if err := json.Unmarshal(summaryRaw, &summary); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"attempts_failed", "real_attempts_charged", "already_used_asn_skips", "degraded_asn_skips", "distinct_healthy_asns", "real_attempt_cap", "asn_skip_cap", "pre_admission_fails", "pre_admission_fail_cap", "catalog_attempts", "catalog_pre_admission_failures", "selection_stop_reason"} {
		if _, ok := summary[key]; !ok {
			t.Fatalf("missing budget field %s", key)
		}
	}
	if summary["distinct_healthy_asns"] != float64(2) || summary["selection_stop_reason"] != "complete" {
		t.Fatalf("unexpected budget summary: %v", summary)
	}

	// Verify all artifacts expected by .github/workflows/blank.yml exist.
	for _, name := range []string{
		"vpnobratno-observations.jsonl",
		"geosite-vpnobratno-summary.json",
		"vpn_gate_summary.json",
		"vpn_gate_providers.tsv",
		"vpn_gate_measurements.jsonl",
	} {
		if info, err := os.Stat(filepath.Join(outDir, name)); err != nil || info.Size() == 0 {
			t.Fatalf("missing or empty artifact %s: %v", name, err)
		}
	}

	// Verify operation metrics remain strict JSONL with one row per event.
	metricsRaw, err := os.ReadFile(metricsPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := vpnJSONLLines(string(metricsRaw))
	if len(lines) == 0 {
		t.Fatal("missing operation metric rows")
	}
	for _, line := range lines {
		var event map[string]any
		if err := common.DecodeStrictJSON([]byte(line), &event); err != nil || event["event"] == nil {
			t.Fatalf("invalid operation metric row: %s", line)
		}
	}
}

func TestVPNMeasureRequiresNamespaceAndHandlesIncomplete(t *testing.T) {
	root := wave1RepoRoot(t)
	_, batchPath, _ := vpnMeasureTestPlan(t, []string{"service-one.example.com"})
	invPath := filepath.Join(t.TempDir(), "inventory.tsv")
	csv := vpnMeasureTestCatalog(t, [][2]string{
		{"vpn1", "91.200.12.1"},
		{"vpn2", "91.200.12.2"},
	})
	if err := os.WriteFile(invPath, []byte("category\tprefix\nru\t91.200.12.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("UTLS_PROBE", "/mock/utls-probe")
	t.Setenv("UTLS_RU_PREFIXES", "/mock/prefixes.txt")

	// 1. Namespace failure must fail closed before touching firewall.
	fwCalled := false
	nsDeps := vpnMeasureDeps{
		requireNamespace: func() error { return errors.New("isolated VPN namespace required") },
		firewallEnter: func(_, _, _ string, _ int) error {
			fwCalled = true
			return nil
		},
		parkingRegPath: filepath.Join(root, "data", "parking-fingerprints.json"),
		now:            time.Now,
	}
	outDir := filepath.Join(t.TempDir(), "out-ns")
	if err := vpnMeasureRun([]string{batchPath, invPath, "/unused", outDir}, testMeasureDeps(nsDeps)); err == nil {
		t.Fatalf("expected namespace error")
	}
	if fwCalled {
		t.Fatalf("firewallEnter must not be called when namespace check fails")
	}

	// 2. Duplicate ASN across both servers yields 1/2 exits with candidate_pool_exhausted ->
	// succeeds in single_ru_asn fallback mode and writes summary artifacts.
	baseTime := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var tick int64
	nextTime := func() time.Time {
		n := atomic.AddInt64(&tick, 1)
		return baseTime.Add(time.Duration(n) * time.Second)
	}
	dupDeps := vpnMeasureDeps{
		requireNamespace: func() error { return nil },
		fetchCatalog:     func(context.Context) (string, error) { return csv, nil },
		firewallEnter:    func(_, _, _ string, _ int) error { return nil },
		firewallRestore:  func(_ string) error { return nil },
		startTunnel: func(_ context.Context, _, _, _ string, _ time.Duration) (string, func(), error) {
			return "tun0", func() {}, nil
		},
		verifyExit: func(_ context.Context, _ string) (vpnMeasureExitInfo, error) {
			return vpnMeasureExitInfo{IP: "91.200.12.1", ASN: 2001, Country: "RU", VerifiedBySources: 2}, nil
		},
		probeHealth: func(_ context.Context, _, _ string) (bool, map[string]any) {
			return true, map[string]any{"healthy": true, "ru_https": true, "global_https": true, "doh": true}
		},
		probeNames: func(_ context.Context, _, _, _, _ string, names []string, _ bool) (map[string]map[string]any, map[string]any, error) {
			ts := nextTime()
			out := make(map[string]map[string]any, len(names))
			for _, n := range names {
				out[n] = vpnMeasureMockObs(n, ts)
			}
			return out, nil, nil
		},
		parkingRegPath: filepath.Join(root, "data", "parking-fingerprints.json"),
		now:            nextTime,
	}
	outSingle := filepath.Join(t.TempDir(), "out-single")
	if err := vpnMeasureRun([]string{batchPath, invPath, "/unused", outSingle, "--exits", "2", "--attempts", "2"}, testMeasureDeps(dupDeps)); err != nil {
		t.Fatalf("expected single_ru_asn success for 1 healthy RU exit after pool exhaustion, got: %v", err)
	}
	singleSumRaw, err := os.ReadFile(filepath.Join(outSingle, "geosite-vpnobratno-summary.json"))
	if err != nil {
		t.Fatalf("expected geosite-vpnobratno-summary.json on single_ru_asn run: %v", err)
	}
	var singleSum map[string]any
	if err := json.Unmarshal(singleSumRaw, &singleSum); err != nil {
		t.Fatal(err)
	}
	if singleSum["upstream_state"] != "COMPLETE" || singleSum["quorum_mode"] != "single_ru_asn" || singleSum["quorum_reason"] != "candidate_pool_exhausted" {
		t.Fatalf("unexpected single_ru_asn summary: %#v", singleSum)
	}
	gateSumRaw, err := os.ReadFile(filepath.Join(outSingle, "vpn_gate_summary.json"))
	if err != nil {
		t.Fatalf("expected vpn_gate_summary.json on single_ru_asn run: %v", err)
	}
	var gateSum map[string]any
	if err := json.Unmarshal(gateSumRaw, &gateSum); err != nil {
		t.Fatal(err)
	}
	if gateSum["state"] != "COMPLETE" || gateSum["quorum_mode"] != "single_ru_asn" {
		t.Fatalf("unexpected single_ru_asn gate summary: %#v", gateSum)
	}

	// 3. Zero healthy RU exits must still fail closed with incomplete error.
	zeroDeps := dupDeps
	zeroDeps.startTunnel = func(_ context.Context, _, _, _ string, _ time.Duration) (string, func(), error) {
		return "", nil, errors.New("tunnel failed")
	}
	outZero := filepath.Join(t.TempDir(), "out-zero")
	err = vpnMeasureRun([]string{batchPath, invPath, "/unused", outZero, "--exits", "2", "--attempts", "2"}, testMeasureDeps(zeroDeps))
	if err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("expected incomplete error for 0 healthy RU exits, got: %v", err)
	}
	zeroSumRaw, statErr := os.ReadFile(filepath.Join(outZero, "vpn_gate_summary.json"))
	if statErr != nil {
		t.Fatalf("expected vpn_gate_summary.json on 0-exit incomplete run: %v", statErr)
	}
	var zeroSum map[string]any
	if err := json.Unmarshal(zeroSumRaw, &zeroSum); err != nil {
		t.Fatal(err)
	}
	if zeroSum["state"] != "INCOMPLETE" || zeroSum["quorum_mode"] != "incomplete" {
		t.Fatalf("unexpected 0-exit gate summary: %#v", zeroSum)
	}
}

func TestVPNMeasureIgnoresInventoryAndUpstreamPaths(t *testing.T) {
	root := wave1RepoRoot(t)
	_, batchPath, _ := vpnMeasureTestPlan(t, []string{"service-one.example.com"})
	invPath := filepath.Join(t.TempDir(), "missing-inventory.tsv")
	upstreamPath := filepath.Join(t.TempDir(), "missing-upstream")
	t.Setenv("UTLS_PROBE", "/mock/utls-probe")
	t.Setenv("UTLS_RU_PREFIXES", "/mock/prefixes.txt")

	csv := vpnMeasureTestCatalog(t, [][2]string{{"vpn1", "91.200.12.1"}})
	fetched := false
	baseTime := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var tick int64
	nextTime := func() time.Time {
		n := atomic.AddInt64(&tick, 1)
		return baseTime.Add(time.Duration(n) * time.Second)
	}
	deps := vpnMeasureDeps{
		requireNamespace: func() error { return nil },
		fetchCatalog: func(_ context.Context) (string, error) {
			fetched = true
			return csv, nil
		},
		firewallEnter:   func(_, _, _ string, _ int) error { return nil },
		firewallRestore: func(_ string) error { return nil },
		startTunnel: func(_ context.Context, _, _, _ string, _ time.Duration) (string, func(), error) {
			return "tun0", func() {}, nil
		},
		verifyExit: func(_ context.Context, _ string) (vpnMeasureExitInfo, error) {
			return vpnMeasureExitInfo{IP: "91.200.12.1", ASN: 2001, Country: "RU", VerifiedBySources: 2}, nil
		},
		probeHealth: func(_ context.Context, _, _ string) (bool, map[string]any) {
			return true, map[string]any{"healthy": true, "ru_https": true, "global_https": true, "doh": true}
		},
		probeNames: func(_ context.Context, _, _, _, _ string, names []string, _ bool) (map[string]map[string]any, map[string]any, error) {
			ts := nextTime()
			out := make(map[string]map[string]any, len(names))
			for _, n := range names {
				out[n] = vpnMeasureMockObs(n, ts)
			}
			return out, nil, nil
		},
		parkingRegPath: filepath.Join(root, "data", "parking-fingerprints.json"),
		now:            nextTime,
	}
	outDir := filepath.Join(t.TempDir(), "out")
	if err := vpnMeasureRun([]string{batchPath, invPath, upstreamPath, outDir, "--exits", "1", "--attempts", "1"}, testMeasureDeps(deps)); err != nil {
		t.Fatalf("vpnMeasureRun with missing inventory and upstream failed: %v", err)
	}
	if !fetched {
		t.Fatal("expected the live catalog to be fetched")
	}
}

func TestVPNMeasureRetriesOnlyConnectFailureWithFallbackTransport(t *testing.T) {
	root := wave1RepoRoot(t)
	_, batchPath, _ := vpnMeasureTestPlan(t, []string{"service-one.example.com"})
	invPath := filepath.Join(t.TempDir(), "inventory.tsv")
	if err := os.WriteFile(invPath, []byte("category\tprefix\nru\t91.200.12.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("UTLS_PROBE", "/mock/utls-probe")
	t.Setenv("UTLS_RU_PREFIXES", "/mock/prefixes.txt")
	primaryConfig := vpnObratnoTestOVPN("91.200.30.1", "udp", 1194)
	fallbackConfig := vpnObratnoTestOVPN("91.200.30.1", "tcp-client", 443)
	primaryProfile, err := vpnTunnelInspect(primaryConfig)
	if err != nil {
		t.Fatal(err)
	}
	fallbackProfile, err := vpnTunnelInspect(fallbackConfig)
	if err != nil {
		t.Fatal(err)
	}
	server := vpnTunnelServer{Hostname: "vpn301.opengw.net", ServerIP: "91.200.30.1", CountryShort: "RU",
		Config: primaryConfig, Profile: primaryProfile, FallbackConfig: fallbackConfig,
		FallbackProfile: &fallbackProfile, FallbackServerIP: "91.200.30.1"}

	runCase := func(t *testing.T, primaryConnectFails bool) (starts, enters int, restoreDirs []string, runErr error) {
		t.Helper()
		baseTime := time.Now().UTC()
		var tick int64
		nextTime := func() time.Time { return baseTime.Add(time.Duration(atomic.AddInt64(&tick, 1)) * time.Second) }
		var currentProto string
		var primaryFwDir string
		var primaryLogPath, primaryReadyPath string
		deps := vpnMeasureDeps{
			requireNamespace: func() error { return nil },
			fetchCatalog:     func(context.Context) (string, error) { return vpnMeasureTestCatalog(t, nil), nil },
			fetchVPNObratno:  func(context.Context, int) ([]vpnTunnelServer, error) { return []vpnTunnelServer{server}, nil },
			firewallEnter: func(dir, _, proto string, _ int) error {
				enters++
				if proto == "udp" {
					primaryFwDir = dir
				} else {
					if dir == primaryFwDir {
						return fmt.Errorf("fallback reused primary firewall directory %q", dir)
					}
					if len(restoreDirs) != 1 || restoreDirs[0] != primaryFwDir {
						return fmt.Errorf("primary firewall was not restored before fallback: %v", restoreDirs)
					}
				}
				marker := filepath.Join(dir, "exclusive")
				f, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
				if err != nil {
					return err
				}
				_ = f.Close()
				if err := os.WriteFile(filepath.Join(dir, "snapshots-ready"), nil, 0600); err != nil {
					return err
				}
				currentProto = proto
				return nil
			},
			firewallRestore: func(dir string) error {
				restoreDirs = append(restoreDirs, dir)
				_ = os.Remove(filepath.Join(dir, "exclusive"))
				_ = os.Remove(filepath.Join(dir, "snapshots-ready"))
				return nil
			},
			startTunnel: func(_ context.Context, _, logPath, readyPath string, _ time.Duration) (string, func(), error) {
				starts++
				if starts == 1 {
					primaryLogPath, primaryReadyPath = logPath, readyPath
				} else if starts == 2 {
					if logPath == primaryLogPath || readyPath == primaryReadyPath || logPath == readyPath {
						return "", nil, errors.New("fallback log and ready paths were not fresh")
					}
				}
				if starts == 1 && primaryConnectFails {
					return "", nil, errors.New("udp connect failed")
				}
				if currentProto != "tcp-client" && primaryConnectFails {
					return "", nil, fmt.Errorf("fallback did not enter TCP firewall: %s", currentProto)
				}
				return "tun0", func() {}, nil
			},
			verifyExit: func(context.Context, string) (vpnMeasureExitInfo, error) {
				if !primaryConnectFails {
					return vpnMeasureExitInfo{}, errors.New("exit verification failed")
				}
				return vpnMeasureExitInfo{IP: "91.200.30.1", ASN: 30301, Country: "RU", VerifiedBySources: 2}, nil
			},
			probeHealth: func(context.Context, string, string) (bool, map[string]any) {
				return true, map[string]any{"healthy": true, "ru_https": true, "global_https": true, "doh": true}
			},
			probeNames: func(_ context.Context, _, _, _, _ string, names []string, _ bool) (map[string]map[string]any, map[string]any, error) {
				observations := make(map[string]map[string]any, len(names))
				for _, name := range names {
					observations[name] = vpnMeasureMockObs(name, nextTime())
				}
				return observations, nil, nil
			},
			parkingRegPath: filepath.Join(root, "data", "parking-fingerprints.json"),
			now:            nextTime,
		}
		outDir := filepath.Join(t.TempDir(), "out")
		runErr = vpnMeasureRun([]string{batchPath, invPath, "/unused", outDir, "--exits", "1", "--attempts", "1"}, testMeasureDeps(deps))
		return
	}

	t.Run("connect failure retries TCP", func(t *testing.T) {
		starts, enters, restoreDirs, err := runCase(t, true)
		if err != nil || starts != 2 || enters != 2 || len(restoreDirs) != 2 || restoreDirs[0] == restoreDirs[1] {
			t.Fatalf("run error=%v starts=%d firewall enters=%d restores=%v", err, starts, enters, restoreDirs)
		}
	})
	t.Run("post-connect verification failure does not retry", func(t *testing.T) {
		starts, enters, restoreDirs, err := runCase(t, false)
		if err == nil || starts != 1 || enters != 1 || len(restoreDirs) != 1 {
			t.Fatalf("run error=%v starts=%d firewall enters=%d restores=%v", err, starts, enters, restoreDirs)
		}
	})
}
