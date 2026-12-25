package main

import "testing"

func TestAutoPromoTrustedCAShadow(t *testing.T) {
	for _, fault := range []string{"none", "system", "stale", "run", "asn", "banned", "invalid-proof", "compact", "published"} {
		t.Run(fault, func(t *testing.T) {
			row, _ := admissionFixture()
			host := "api.example.net"
			cycles := vpnAdmissionList(row["success_receipts"])
			last := journalObject(cycles[len(cycles)-1])
			for _, raw := range journalObject(last["asns"]) {
				journalObject(raw)["first_tls_trust_store"] = "russian_trusted_ca"
			}
			banned := map[string]bool{}
			switch fault {
			case "system":
				journalObject(journalObject(last["asns"])["2"])["first_tls_trust_store"] = "system"
			case "stale":
				row["cycle_key"] = "2026-12-16"
			case "run":
				row["last_run_id"] = "9"
			case "asn":
				row["last_asns"] = []any{"1", "3"}
			case "banned":
				banned["example.net"] = true
			case "invalid-proof":
				journalObject(journalObject(last["asns"])["2"])["sha256"] = "bad"
			case "compact":
				host = "api.example.ru"
			case "published":
				row["published_rule"] = true
				row["source"] = "unknown_rotation"
			}
			state := map[string]any{"domains": map[string]any{host: row}}
			got := autoPromoShadowCandidates(state, "2026-12-17", []any{map[string]any{"host": host}}, banned)
			if fault != "none" {
				if len(got) != 0 {
					t.Fatalf("unexpected candidates %v", got)
				}
				return
			}
			if len(got) != 1 || got[0]["host"] != host || got[0]["production_selected"] != true || got[0]["production_authorization"] != false || got[0]["reason"] != "russian_trusted_ca_verified" {
				t.Fatalf("unexpected candidates %v", got)
			}
		})
	}
}
