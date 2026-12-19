package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func vpnClassifyFixture(t *testing.T, raw string) vpnClassificationInput {
	t.Helper()
	var in vpnClassificationInput
	if err := ctDecode(strings.NewReader(raw), &in); err != nil {
		t.Fatal(err)
	}
	r, err := readParkingRegistry("../../data/parking-fingerprints.json")
	if err != nil {
		t.Fatal(err)
	}
	return r.annotate(in)
}
func TestVPNClassifyRawSafety(t *testing.T) {
	r, err := readParkingRegistry("../../data/parking-fingerprints.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ body, want string }{
		{"<html><body>&#x1c;</body></html>", "UNKNOWN"},
		{"<html><body>&#1;</body></html>", "UNKNOWN"},
		{"<html><body>&nbsp;</body></html>", "UNKNOWN"},
		{"<html><script>var a='body'</script></html>", "UNKNOWN"},
		{"<html><textarea><script>hidden</script></textarea></html>", "UNKNOWN"},
		{"<html><body>Actual service</body></html>", "ALIVE_RU"},
		{"error\u00a01020", "GEO_OR_WAF_BLOCKED"},
		{"verıfy that you are human", "GEO_OR_WAF_BLOCKED"},
	} {
		t.Run(tc.body, func(t *testing.T) {
			in := vpnClassificationInput{Evidence: map[string]any{"host": "example.com", "hops": []any{map[string]any{"tcp": true, "tls": true, "tls_verified": true, "tls_trust_store": "system", "http": json.Number("200"), "body_sample": tc.body, "headers": map[string]any{"content-type": "text/html"}}}}}
			if got := vpnClassify(r.annotate(in)); got.Verdict != tc.want {
				t.Fatalf("got %+v want %s", got, tc.want)
			}
		})
	}
	for _, raw := range []string{
		`{"evidence":{"hops":[{"tcp":true,"tls":true,"tls_verified":true,"tls_trust_store":[],"http":200,"body_sample":"ok"}]},"parking":[{}]}`,
		`{"evidence":{"hops":[{"tcp":true,"tls":true,"tls_verified":true,"http":200,"body_sample":"ok","headers":{"location":[]}}]},"parking":[{}]}`,
	} {
		if got := vpnClassify(vpnClassifyFixture(t, raw)); got.Verdict != "UNKNOWN" {
			t.Fatal(got)
		}
	}
}
func TestVPNClassifyExactURLAndCanary(t *testing.T) {
	a, ok := vpnURLIdentity("https://example.com/тест/")
	b, bok := vpnURLIdentity("https://example.com/%D1%82%D0%B5%D1%81%D1%82")
	if !ok || !bok || a == b {
		t.Fatalf("raw path identity %q %q", a, b)
	}
	in := vpnClassifyFixture(t, `{"evidence":{"hops":[{"tcp":true,"tls":true,"tls_verified":true,"tls_trust_store":"system","http":200,"body_sample":"ok"}]},"parking":[{}]}`)
	rows := map[string]vpnClassificationInput{}
	for _, h := range vpnCanaryHosts[:3] {
		rows[h] = in
	}
	if got := vpnCanaryEvaluate(rows); got["status"] != "HEALTHY" || got["passed"] != 3 {
		t.Fatal(got)
	}
	rows[vpnCanaryHosts[0]] = vpnClassifyFixture(t, `{"evidence":{"hops":[{"tcp":true,"tls":true,"tls_verified":true,"http":200,"body_sample":"ok"}]},"parking":[{}]}`)
	if got := vpnCanaryEvaluate(rows); got["status"] != "VPN_EXIT_DEGRADED" || got["passed"] != 2 {
		t.Fatal(got)
	}
}

func TestVPNClassifyParkingSuppliedAnnotationsIgnored(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{`{"evidence":{"hops":[{"tcp":true,"tls":true,"tls_verified":true,"http":200,"body_sample":"actual service"}]},"parking":[{"confirmed":true}],"registry_expired":true}`, "ALIVE_RU"},
		{`{"evidence":{"hops":[{"tcp":true,"tls":true,"tls_verified":true,"http":200,"body_sample":"this domain is parked","dns_ns":["ns.parkingcrew.net"]}]},"parking":[{}]}`, "PARKED"},
	} {
		if got := vpnClassify(vpnClassifyFixture(t, tc.raw)); got.Verdict != tc.want {
			t.Fatalf("got %+v want %s", got, tc.want)
		}
	}
}

func TestVPNContentfulUnmatchedHiddenEnd(t *testing.T) {
	for _, tag := range []string{"script", "style", "noscript", "template"} {
		for _, end := range []string{"</title>", "</head>"} {
			body := "<html><" + tag + ">" + end + "hidden text</" + tag + "></html>"
			if vpnContentful(body, "text/html") {
				t.Errorf("hidden text exposed: %s", body)
			}
		}
	}
}
