package main

import "testing"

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
