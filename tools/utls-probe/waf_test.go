package main

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestWAFSignature(t *testing.T) {
	for _, tc := range []struct {
		status     int
		headers    map[string]string
		body, want string
	}{
		{451, nil, "", "geo_block"},
		{403, map[string]string{"cf-mitigated": "challenge"}, "", "cloudflare_challenge"},
		{403, nil, "Qrator access denied", "qrator_block"},
		{403, nil, "DDoS-Guard blocked", "ddos-guard_block"},
		{403, map[string]string{"server": "cloudflare"}, "Forbidden", ""},
		{401, nil, "Unauthorized", ""},
	} {
		if got := wafSignature(tc.status, tc.headers, tc.body); got != tc.want {
			t.Fatalf("%+v: %q", tc, got)
		}
	}
}
func TestSeparateTLSAndHTTP(t *testing.T) {
	e := localEngine(t, true, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) })
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	r := e.probe(ctx, "example.com")
	if len(r.Hops) != 1 {
		t.Fatalf("%+v", r)
	}
	h := r.Hops[0]
	if !h.TLSOK || !h.TLSSANMatch || h.HTTPStatus != 401 || h.Status != 401 || h.WAFSignature != "" {
		t.Fatalf("%+v", h)
	}
}
