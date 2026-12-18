package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVPNReceiptCanonicalUTF8(t *testing.T) {
	v := map[string]any{"z": "<>& / \\u2028", "a": "я\u2028\u2029\n\"\\"}
	got, err := vpnReceiptCanonical(v)
	if err != nil {
		t.Fatal(err)
	}
	want := "{\"a\":\"я\u2028\u2029\\n\\\"\\\\\",\"z\":\"<>& / \\\\u2028\"}"
	if string(got) != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func vpnReceiptFixture(t *testing.T, registry *parkingRegistry, passing int) map[string]any {
	t.Helper()
	controls := map[string]vpnClassificationInput{}
	raw := map[string]any{}
	for i, host := range vpnCanaryHosts {
		obs := map[string]any{"host": host, "observed_at": "2026-12-08T09:35:00Z", "hops": []any{map[string]any{
			"tcp": true, "tls": true, "tls_verified": true, "tls_trust_store": "system", "http": json.Number("200"), "body_sample": "content",
		}}}
		if i >= passing {
			obs["error"] = "http_timeout"
		}
		raw[host] = obs
		controls[host] = registry.annotate(vpnClassificationInput{Evidence: obs})
	}
	phase := func() map[string]any {
		report := vpnCanaryEvaluate(controls)
		report["raw"] = raw
		report["started"], report["finished"] = 1, 2
		return report
	}
	return map[string]any{"pre": phase(), "post": phase()}
}

func TestVPNReceiptSealAndVerify(t *testing.T) {
	registry, err := readParkingRegistry("../../data/parking-fingerprints.json")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, passing := range []int{3, 2} {
		fixture := vpnReceiptFixture(t, registry, passing)
		raw, err := json.Marshal(fixture)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := vpnReceiptWrite(dir, raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = vpnReceiptWrite(dir, raw); err == nil {
			t.Fatal("overwrote an existing receipt")
		}
		path := filepath.Join(dir, "vpn-exit-"+digest+".json")
		got, receipt, err := vpnReceiptRead(path, registry)
		if passing == 2 {
			if err == nil || !strings.Contains(err.Error(), "VPN_EXIT_DEGRADED") {
				t.Fatalf("degraded receipt: %v", err)
			}
			continue
		}
		if err != nil || got != digest {
			t.Fatalf("read %s: %v", got, err)
		}
		pre := receipt["pre"].(map[string]any)
		pre["raw"].(map[string]any)[vpnCanaryHosts[0]].(map[string]any)["error"] = "http_timeout"
		if err = vpnReceiptVerifyCanary(receipt, registry); err == nil || !strings.Contains(err.Error(), "summary differs") {
			t.Fatalf("forged summary accepted: %v", err)
		}
		contents, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, append(contents, ' '), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err = vpnReceiptRead(path, registry); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
			t.Fatalf("tampered receipt accepted: %v", err)
		}
		// A matching filename alone cannot make noncanonical JSON valid.
		sum := sha256.Sum256(append(contents, ' '))
		noncanonical := filepath.Join(dir, "vpn-exit-"+hex.EncodeToString(sum[:])+".json")
		if err = os.WriteFile(noncanonical, append(contents, ' '), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err = vpnReceiptRead(noncanonical, registry); err == nil || !strings.Contains(err.Error(), "noncanonical") {
			t.Fatalf("noncanonical receipt accepted: %v", err)
		}
	}
}
