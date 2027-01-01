package journal

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func lifecycleFixtures(t *testing.T, kind string) (map[string]any, *parkingRegistry) {
	t.Helper()
	reg, err := readParkingRegistry("../../data/parking-fingerprints.json")
	if err != nil {
		t.Fatal(err)
	}
	row, _ := admissionFixture()
	cycles := vpnAdmissionList(row["success_receipts"])
	for i, raw := range cycles {
		c := JournalObject(raw)
		c["verdict"] = kind
		if kind != "ALIVE_RU" {
			day := []string{"2026-12-08", "2026-12-17"}[i]
			c["cycle_key"] = day
			c["checked_at"] = day + "T12:00:00Z"
		}
		for _, a := range JournalObject(c["asns"]) {
			proof := JournalObject(a)
			proof["verdict"] = kind
			switch kind {
			case "PARKED":
				proof["final_host"] = row["domain"]
				proof["parking"] = map[string]any{"registry_sha256": reg.Digest, "categories": []any{"dns_ns", "html_content"}, "strong_page": true, "fingerprints": []any{"expired_ru", "registrar_parking_dns"}}
			case "UNKNOWN":
				proof["final_host"] = row["domain"]
				proof["http"] = json.Number("410")
				proof["first_tls_trust_store"] = "system"
				proof["service_closed"] = map[string]any{"registry_sha256": reg.Digest, "http_status": json.Number("410"), "markers": []any{"shutdown_ru"}, "dns_categories": []any{"dns_ns"}, "dns_fingerprints": []any{"registrar_parking_dns"}}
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

func TestJournalLifecycleParkingIntervals(t *testing.T) {
	for _, tc := range []struct {
		name string
		days []int
		want bool
	}{
		{"seven", []int{0, 7}, false},
		{"eight", []int{0, 8}, true},
		{"nine", []int{0, 9}, true},
		{"ten", []int{0, 10}, true},
		{"eleven", []int{0, 11}, false},
		{"three cycles", []int{0, 8, 18}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q, reg := lifecycleFixtures(t, "PARKED")
			original := vpnAdmissionList(q["cycles"])
			cycles := make([]any, 0, len(tc.days))
			start := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
			for i, offset := range tc.days {
				cycle := make(map[string]any)
				for key, value := range JournalObject(original[i%len(original)]) {
					cycle[key] = value
				}
				day := start.AddDate(0, 0, offset).Format("2006-01-02")
				cycle["cycle_key"], cycle["checked_at"] = day, day+"T12:00:00Z"
				cycle["run_id"] = string(rune('1' + i))
				cycles = append(cycles, cycle)
			}
			q["cycles"] = cycles
			last := JournalObject(cycles[len(cycles)-1])
			row := JournalObject(q["row"])
			row["cycle_key"], row["last_run_id"] = last["cycle_key"], last["run_id"]
			if got := JournalLifecycleEvidence("evidence-parking", q, reg); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestJournalLifecycleRecoveryRejectsTwoDayInterval(t *testing.T) {
	q, reg := lifecycleFixtures(t, "ALIVE_RU")
	last := JournalObject(vpnAdmissionList(q["cycles"])[1])
	last["cycle_key"], last["checked_at"] = "2026-12-18", "2026-12-18T12:00:00Z"
	JournalObject(q["row"])["cycle_key"] = last["cycle_key"]
	if JournalLifecycleEvidence("evidence-recovery", q, reg) {
		t.Fatal("two-day recovery interval credited")
	}
}

func TestJournalLifecycleEvidence(t *testing.T) {
	for _, kind := range []string{"PARKED", "UNKNOWN", "ALIVE_RU"} {
		for _, fault := range []string{"none", "same-exit", "replay", "date", "gap", "stale", "last-asn", "typed", "malformed", "mixed-kind"} {
			t.Run(kind+"/"+fault, func(t *testing.T) {
				q, reg := lifecycleFixtures(t, kind)
				cs := vpnAdmissionList(q["cycles"])
				first, last := JournalObject(cs[0]), JournalObject(cs[1])
				a := JournalObject(JournalObject(last["asns"])["2"])
				row := JournalObject(q["row"])
				switch fault {
				case "same-exit":
					a["exit_ip"] = "1.1.1.1"
				case "replay":
					last["run_id"] = first["run_id"]
					row["last_run_id"] = first["run_id"]
				case "date":
					last["checked_at"] = "2026-12-16T23:59:00Z"
				case "gap":
					first["cycle_key"], first["checked_at"] = "2026-12-01", "2026-12-01T00:00:00Z"
				case "stale":
					row["cycle_key"] = "2026-12-18"
				case "last-asn":
					row["last_asns"] = []any{"1", "3"}
				case "mixed-kind":
					first["verdict"] = "DEAD"
				case "typed":
					switch kind {
					case "PARKED":
						JournalObject(a["parking"])["fingerprints"] = []any{"shutdown_ru", "registrar_parking_dns"}
					case "UNKNOWN":
						a["first_tls_trust_store"] = "unverified"
					case "ALIVE_RU":
						a["final_host"] = "other.example.net"
					}
				case "malformed":
					switch kind {
					case "PARKED":
						JournalObject(a["parking"])["categories"] = []any{map[string]any{}, "html_content"}
					case "UNKNOWN":
						JournalObject(a["service_closed"])["dns_fingerprints"] = []any{[]any{}}
					case "ALIVE_RU":
						last["reasons"] = []any{[]any{}}
					}
				}
				mode := "evidence-parking"
				if kind == "ALIVE_RU" {
					mode = "evidence-recovery"
				}
				got := JournalLifecycleEvidence(mode, q, reg)
				if got != (fault == "none") {
					t.Fatalf("got %v", got)
				}
			})
		}
	}
}
func TestJournalLifecycleRegistryAndClosure(t *testing.T) {
	q, reg := lifecycleFixtures(t, "PARKED")
	setHash := func(hash string) {
		for _, raw := range vpnAdmissionList(q["cycles"]) {
			for _, v := range JournalObject(JournalObject(raw)["asns"]) {
				JournalObject(JournalObject(v)["parking"])["registry_sha256"] = hash
			}
		}
	}
	setHash(strings.Repeat("e", 64))
	if JournalLifecycleEvidence("evidence-parking", q, reg) {
		t.Fatal("stale registry credited")
	}
	q["current"] = false
	if !JournalLifecycleEvidence("evidence-parking", q, reg) {
		t.Fatal("historical registry rejected")
	}
	a := JournalObject(JournalObject(JournalObject(vpnAdmissionList(q["cycles"])[0])["asns"])["1"])
	JournalObject(a["parking"])["registry_sha256"] = strings.Repeat("f", 64)
	if JournalLifecycleEvidence("evidence-parking", q, reg) {
		t.Fatal("mixed registry credited")
	}
	q, reg = lifecycleFixtures(t, "UNKNOWN")
	if JournalLifecycleEvidence("evidence-closure", q, reg) {
		t.Fatal("closure must have exactly one current receipt")
	}
	q["cycles"] = vpnAdmissionList(q["cycles"])[1:]
	if !JournalLifecycleEvidence("evidence-closure", q, reg) {
		t.Fatal("closure rejected")
	}
}
func TestJournalLifecycleMissingRegistry(t *testing.T) {
	for _, kind := range []string{"PARKED", "UNKNOWN"} {
		for _, current := range []bool{true, false} {
			t.Run(kind+fmt.Sprint(current), func(t *testing.T) {
				q, _ := lifecycleFixtures(t, kind)
				q["current"] = current
				if JournalLifecycleEvidence("evidence-parking", q, nil) {
					t.Fatal("evidence without registry accepted")
				}
			})
		}
	}
}

func TestJournalLifecycleRecoveryContinuity(t *testing.T) {
	q, reg := lifecycleFixtures(t, "ALIVE_RU")
	last := JournalObject(vpnAdmissionList(q["cycles"])[1])
	last["checked_at"] = "2026-12-17T01:00:00Z"
	if JournalLifecycleEvidence("evidence-recovery", q, reg) {
		t.Fatal("less than 20h credited")
	}
	last["checked_at"] = "2026-12-17T12:00:00Z"
	last["reasons"] = []any{"direct_traffic_candidate"}
	if JournalLifecycleEvidence("evidence-recovery", q, reg) {
		t.Fatal("disjoint reasons credited")
	}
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

func TestJournalParkingScopeEvidence(t *testing.T) {
	host, cycle, run, scope := lifecycleScopeFixture()
	if !JournalParkingScopeEvidence(host, cycle, run, scope) {
		t.Fatal("valid pinned-PSL, delegated-DNS and RDAP scope rejected")
	}
	faults := map[string]func(map[string]any){
		"cycle":        func(s map[string]any) { s["cycle_key"] = "2026-12-18" },
		"run":          func(s map[string]any) { s["run_id"] = "124" },
		"unregistered": func(s map[string]any) { JournalObject(s["registration"])["status"] = "unknown" },
		"wrong-root":   func(s map[string]any) { JournalObject(s["registration"])["registrable_domain"] = "other.net" },
		"nxdomain": func(s map[string]any) {
			JournalObject(JournalObject(s["registration"])["dns"])["answers"] = []any{
				map[string]any{"ns": "ns1.example.net", "ip": "1.1.1.1", "rcode": "NXDOMAIN", "ns_referral": true},
			}
		},
		"private-ip": func(s map[string]any) {
			JournalObject(JournalObject(s["registration"])["dns"])["answers"] = []any{
				map[string]any{"ns": "ns1.example.net", "ip": "10.0.0.1", "rcode": "NOERROR", "ns_referral": true},
			}
		},
		"no-authority": func(s map[string]any) {
			JournalObject(JournalObject(s["registration"])["dns"])["answers"] = []any{
				map[string]any{"ns": "ns1.example.net", "ip": "1.1.1.1", "rcode": "NOERROR"},
			}
		},
		"rdap-http": func(s map[string]any) {
			JournalObject(JournalObject(s["registration"])["rdap"])["http"] = json.Number("301")
		},
		"rdap-insecure": func(s map[string]any) {
			JournalObject(JournalObject(s["registration"])["rdap"])["url"] = "http://rdap.example.net/domain/example.net"
		},
		"rdap-query": func(s map[string]any) {
			JournalObject(JournalObject(s["registration"])["rdap"])["url"] = "https://rdap.example.net/domain/example.net?redirect=1"
		},
		"rdap-wrong-root": func(s map[string]any) {
			JournalObject(JournalObject(s["registration"])["rdap"])["url"] = "https://rdap.example.net/domain/other.net"
		},
	}
	for name, mutate := range faults {
		t.Run(name, func(t *testing.T) {
			_, _, _, candidate := lifecycleScopeFixture()
			mutate(candidate)
			if JournalParkingScopeEvidence(host, cycle, run, candidate) {
				t.Fatal("invalid registration scope accepted")
			}
		})
	}
	if JournalParkingScopeEvidence("old.example.org", cycle, run, scope) {
		t.Fatal("different host accepted")
	}
	if JournalParkingScopeEvidence(host, "2026-12-18", run, scope) {
		t.Fatal("stale scope cycle accepted")
	}
	if JournalParkingScopeEvidence(host, cycle, "124", scope) {
		t.Fatal("stale scope run accepted")
	}
}
