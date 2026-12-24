package main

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
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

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
	planDir, batchPath, _ := vpnMeasureTestPlan(t, []string{"service-one.example.com", "service-two.example.com"})
	invPath := filepath.Join(t.TempDir(), "inventory.tsv")
	csv := vpnMeasureTestCatalog(t, [][2]string{
		{"vpn1", "91.200.11.1"},
		{"vpn2", "91.200.12.1"},
		{"vpn3", "91.200.13.1"},
	})
	if err := os.WriteFile(invPath, []byte(csv), 0600); err != nil {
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
	baseTime := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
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

	args := []string{batchPath, invPath, "/unused/upstream", outDir, "--exits", "2", "--attempts", "6", "--connect-timeout", "10"}
	if err := vpnMeasureRun(args, deps); err != nil {
		t.Fatalf("vpnMeasureRun failed: %v", err)
	}
	if fwEnterCount != 3 || fwRestoreCount != 3 || tunnelStopCount != 3 {
		t.Fatalf("resource cleanup mismatch: fwEnter=%d fwRestore=%d tunnelStop=%d", fwEnterCount, fwRestoreCount, tunnelStopCount)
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

	// Verify content-addressed exit receipts and compatibility with vpnCollectRun.
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(oldWD) }()

	collected, err := vpnCollectRun(planDir, resultsDir, true, true)
	if err != nil {
		t.Fatalf("vpnCollectRun failed on vpnMeasureRun output: %v", err)
	}
	if errs, _ := collected["errors"].([]string); len(errs) > 0 {
		t.Fatalf("vpnCollectRun reported errors: %v", errs)
	}
	if errsAny, _ := collected["errors"].([]any); len(errsAny) > 0 {
		t.Fatalf("vpnCollectRun reported errors: %v", errsAny)
	}

	// Verify operation metrics are accepted by vpnShardOpCounts.
	manifestRaw, err := os.ReadFile(filepath.Join(planDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	mVal, err := scheduleDecodeJSON(manifestRaw)
	if err != nil {
		t.Fatal(err)
	}
	if opCounts := vpnShardOpCounts(shardDir, mVal.(map[string]any)); opCounts == nil {
		t.Fatalf("vpnShardOpCounts rejected pipeline-operation-counts.jsonl")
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
	if err := os.WriteFile(invPath, []byte(csv), 0600); err != nil {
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
	if err := vpnMeasureRun([]string{batchPath, invPath, "/unused", outDir}, nsDeps); err == nil {
		t.Fatalf("expected namespace error")
	}
	if fwCalled {
		t.Fatalf("firewallEnter must not be called when namespace check fails")
	}

	// 2. Duplicate ASN across both servers yields 1/2 exits -> incomplete error + summary artifacts written.
	baseTime := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var tick int64
	nextTime := func() time.Time {
		n := atomic.AddInt64(&tick, 1)
		return baseTime.Add(time.Duration(n) * time.Second)
	}
	dupDeps := vpnMeasureDeps{
		requireNamespace: func() error { return nil },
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
	outInc := filepath.Join(t.TempDir(), "out-inc")
	err := vpnMeasureRun([]string{batchPath, invPath, "/unused", outInc, "--exits", "2", "--attempts", "2"}, dupDeps)
	if err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("expected incomplete error for duplicate ASN, got: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(outInc, "vpn_gate_summary.json")); statErr != nil {
		t.Fatalf("expected vpn_gate_summary.json on incomplete run: %v", statErr)
	}
}

func TestVPNMeasureFetchesLiveCatalogWhenInventoryIsGeoIPTSV(t *testing.T) {
	root := wave1RepoRoot(t)
	_, batchPath, _ := vpnMeasureTestPlan(t, []string{"service-one.example.com"})
	invPath := filepath.Join(t.TempDir(), "inventory.tsv")
	// Realistic GeoIP RU prefix inventory TSV (no #HostName, VPN catalog header).
	if err := os.WriteFile(invPath, []byte("category\tprefix\nru\t91.200.12.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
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
	if err := vpnMeasureRun([]string{batchPath, invPath, "/unused", outDir, "--exits", "1", "--attempts", "1"}, deps); err != nil {
		t.Fatalf("vpnMeasureRun with GeoIP inventory.tsv failed: %v", err)
	}
	if !fetched {
		t.Fatalf("expected fetchCatalog to be called when inventory.tsv has no VPN catalog header")
	}
}
