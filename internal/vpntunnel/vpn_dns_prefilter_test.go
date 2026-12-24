package vpntunnel

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--dns-prefilter" {
		switch os.Getenv("GEOSITE_TEST_DNS_PROBE") {
		case "invalid":
			fmt.Print("invalid")
		case "complete":
			fmt.Print(`[{"host":"a.example","dns_reason":"dns_bogon_ip"}]`)
		default:
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestVPNDNSPrefilterContract(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	target := []vpnAdmissionRow{{"host": "a.example"}}
	for _, tc := range []struct {
		name          string
		binary        string
		status        string
		kept, skipped int
	}{
		{"missing binary", filepath.Join(t.TempDir(), "missing.exe"), "unavailable", 1, 0},
		{"failed", exe, "unavailable", 1, 0},
		{"invalid response", exe, "unavailable", 1, 0},
		{"complete", exe, "complete", 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GEOSITE_TEST_DNS_PROBE", tc.name)
			log, err := os.CreateTemp(t.TempDir(), "stderr")
			if err != nil {
				t.Fatal(err)
			}
			old := os.Stderr
			os.Stderr = log
			kept, skipped, probeErr := vpnDNSPrefilter(target, tc.binary)
			os.Stderr = old
			if err := log.Close(); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(log.Name())
			if err != nil {
				t.Fatal(err)
			}
			if probeErr != nil || skipped == nil || len(kept) != tc.kept || len(skipped) != tc.skipped {
				t.Fatalf("kept=%v skipped=%v err=%v", kept, skipped, probeErr)
			}
			if tc.kept == 1 && !reflect.DeepEqual(kept, target) {
				t.Fatal("targets changed")
			}
			if tc.skipped == 0 {
				b, _ := json.Marshal(skipped)
				if string(b) != "{}" {
					t.Fatalf("skipped=%s", b)
				}
			}
			if !strings.Contains(string(raw), `VPN_DNS_PREFILTER {"status":"`+tc.status+`"}`) {
				t.Fatalf("log=%q", raw)
			}
		})
	}
	oversized := make([]vpnAdmissionRow, 161)
	for i := range oversized {
		oversized[i] = vpnAdmissionRow{"host": fmt.Sprintf("h%d.example", i)}
	}
	for _, rows := range [][]vpnAdmissionRow{oversized, {{"host": "a.example"}, {"host": "a.example"}}, {{"host": ""}}, {{}}} {
		if _, _, err := vpnDNSPrefilter(rows, exe); err == nil {
			t.Fatalf("accepted %v", rows)
		}
	}
}

func TestVPNDNSProbeRequired(t *testing.T) {
	targets := []vpnAdmissionRow{{"host": "a.example"}}
	for _, tc := range []struct {
		disabled  bool
		targets   []vpnAdmissionRow
		probe     string
		wantError bool
	}{
		{false, targets, "", true},
		{false, targets, "  ", true},
		{true, targets, "", false},
		{false, nil, "", false},
		{false, targets, "probe", false},
	} {
		if err := vpnRequireDNSProbe(tc.disabled, tc.targets, tc.probe); (err != nil) != tc.wantError {
			t.Fatalf("%+v: %v", tc, err)
		}
	}
}

func TestVPNDNSPrefilterResult(t *testing.T) {
	names := []string{"a.example", "b.example"}
	for _, tc := range []struct {
		name, raw string
		valid     bool
		count     int
	}{
		{"global reasons", `[{"host":"a.example","dns_reason":"dns_nxdomain_confirmed"},{"host":"b.example","dns_reason":"dns_bogon_ip"}]`, true, 2},
		{"public or timeout", `[{"host":"a.example"},{"host":"b.example","dns_reason":""}]`, true, 0},
		{"incomplete", `[{"host":"a.example","dns_reason":"dns_bogon_ip"}]`, false, 0},
		{"unknown reason", `[{"host":"a.example","dns_reason":"nxdomain"},{"host":"b.example"}]`, false, 0},
		{"wrong order", `[{"host":"b.example"},{"host":"a.example"}]`, false, 0},
		{"trailing", `[{"host":"a.example"},{"host":"b.example"}] {}`, false, 0},
		{"jsonl", "{\"host\":\"a.example\"}\n{\"host\":\"b.example\"}", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			skipped, err := vpnDNSPrefilterResult(names, []byte(tc.raw))
			if (err == nil) != tc.valid || len(skipped) != tc.count {
				t.Fatalf("skipped=%v err=%v", skipped, err)
			}
		})
	}
}
