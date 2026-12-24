package main

import "testing"

func TestVPNCollectTrustContract(t *testing.T) {
	hop := map[string]any{"tls_verified": true, "tls_trust_store": "system"}
	obs := map[string]any{"hops": []any{hop}}
	rec := map[string]any{"tls_trust_store": "system"}
	if !vpnCollectTrustValid(obs, rec) {
		t.Fatal("valid trust rejected")
	}
	rec["tls_trust_store"] = "russian_trusted_ca"
	if vpnCollectTrustValid(obs, rec) {
		t.Fatal("mismatched trust accepted")
	}
	rec["tls_trust_store"] = "system"
	delete(hop, "tls_trust_store")
	if vpnCollectTrustValid(obs, rec) {
		t.Fatal("missing trust accepted")
	}
	hop["tls_trust_store"] = "unknown"
	if vpnCollectTrustValid(obs, rec) {
		t.Fatal("unknown trust accepted")
	}
	hop["tls_trust_store"] = "system"
	obs["hops"] = []any{map[string]any{"tls_verified": true}, hop}
	if vpnCollectTrustValid(obs, rec) {
		t.Fatal("invalid intermediate hop accepted")
	}
	obs["hops"] = []any{nil}
	if vpnCollectTrustValid(obs, rec) {
		t.Fatal("malformed hop accepted")
	}
}
