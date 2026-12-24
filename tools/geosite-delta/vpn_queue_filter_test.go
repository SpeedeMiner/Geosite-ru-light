package main

import "testing"

func TestVPNResearchQueueFilterParity(t *testing.T) {
	r := vpnAdmissionFixture(t, `{"categories":{"RU":{}},"queue":{
 "direct.vendor.net":{"reasons":["ru_asn_ip","unsupported","ru_asn_ip"]},
 "official.vendor.net":{"reasons":[],"signals":["OFFICIAL_ENDPOINT"],"official_endpoints":[{"url":"https://official.vendor.net/"}]},
 "seed.vendor.net":{"reasons":[],"diagnostic_kind":"seed_dependency","seeds":["seed.net"],"signals":["DNS_CNAME"]},
 "inventory.vendor.net":{"reasons":[],"diagnostic_kind":"external_inventory","signals":["EXTERNAL_INVENTORY"],"dns_checked":"yes"},
 "legacy.vendor.net":{"reasons":["unsupported"]},
 "csp.vendor.net":{"reasons":[],"diagnostic_kind":"seed_dependency","seeds":["seed.net"],"signals":["CSP"]},
 "noseed.vendor.net":{"reasons":[],"diagnostic_kind":"seed_dependency","signals":["DNS_CNAME"]},
 "nodns.vendor.net":{"reasons":[],"diagnostic_kind":"external_inventory","signals":["EXTERNAL_INVENTORY"],"dns_checked":"no"},
 "noendpoint.vendor.net":{"reasons":[],"signals":["OFFICIAL_ENDPOINT"]},
 "unmarked.vendor.net":{"reasons":[],"signals":["DNS_CNAME"],"seeds":["seed.net"]}
 }}`)
	got, err := vpnAdmitEffective(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"direct", "official", "seed", "inventory"} {
		if _, ok := got.Queue[h+".vendor.net"]; !ok {
			t.Errorf("missing %s", h)
		}
	}
	for _, h := range []string{"legacy", "csp", "noseed", "nodns", "noendpoint", "unmarked"} {
		if _, ok := got.Queue[h+".vendor.net"]; ok {
			t.Errorf("unexpected %s", h)
		}
		if _, ok := got.Targets[h+".vendor.net"]; ok {
			t.Errorf("unexpected target %s", h)
		}
	}
	reasons := vpnAdmissionReasons(got.Queue["direct.vendor.net"]["reasons"])
	if len(reasons) != 1 || reasons[0] != "ru_asn_ip" {
		t.Fatalf("reasons: %v", reasons)
	}
	for _, h := range []string{"official", "seed", "inventory"} {
		if vpnAdmissionTruthy(got.Queue[h+".vendor.net"]["reasons"]) {
			t.Errorf("diagnostic gained DIRECT reason: %s", h)
		}
	}
}
