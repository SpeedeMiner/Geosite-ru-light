package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParkingFingerprints(t *testing.T) {
	r, err := readParkingRegistry("../../data/parking-fingerprints.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		body, title string
		ids         []string
	}{
		{"ДОМЕН ПРИПАРКОВАН", "", []string{"parked_ru"}},
		{"неДомен припаркованность", "", nil},
		{"<script>this domain is parked</script><template>buy this domain</template><noscript>this domain is parked</noscript>Active site", "", nil},
		{"<script>window.location='/lander/'</script>Active site", "", []string{"lander_script"}},
		{"<p>Срок&nbsp;регистрации домена истёк</p>", "", []string{"expired_ru"}},
		{"сервис завершил свою работу", "", []string{"shutdown_ru"}},
		{"<b>this domain</b> is parked", "", []string{"parked_en"}},
		{"<template><noscript>hidden</template></noscript>this domain is parked", "", []string{"parked_en"}},
		{"", "Welcome to nginx", []string{"default_hosting"}},
		{"xthis domain is parked", "", nil},
	} {
		var ids []string
		for _, s := range r.page(tc.body, tc.title) {
			ids = append(ids, s.ID)
		}
		if !reflect.DeepEqual(ids, tc.ids) {
			t.Errorf("%q: got %v want %v", tc.body, ids, tc.ids)
		}
	}
	for _, u := range []string{"http://parkingcrew.net/", "https://parkingcrew.net.evil.example/", "https://user@parkingcrew.net/", "https://parkingcrew.net:444/", "https://example.com/%6cander/"} {
		if got := r.redirect(u); len(got) > 0 {
			t.Errorf("unexpected redirect %q: %v", u, got)
		}
	}
	if got := r.redirect("https://ns.parkingcrew.net/lander/"); len(got) != 2 || got[0].Strength != "strong" {
		t.Fatal(got)
	}
	h := vpnAdmissionRow{"dns_ns": []any{"ns.parkingcrew.net"}, "tls_verified": true, "http": json.Number("200"), "body_sample": "this domain is parked"}
	if !parkingConfirmed(r.hop(h)) {
		t.Fatal("missing independent proof")
	}
	h["headers"] = map[string]any{"content-encoding": "gzip"}
	if parkingConfirmed(r.hop(h)) {
		t.Fatal("uninspected proof")
	}
	h["body_encoding"] = "gzip"
	if !parkingConfirmed(r.hop(h)) {
		t.Fatal("decoded proof missing")
	}
	h["error"] = "timeout"
	if parkingConfirmed(r.hop(h)) {
		t.Fatal("failed response proof")
	}
	if parkingConfirmed(r.page("this domain is parked; buy this domain", "")) {
		t.Fatal("same category proof")
	}
	reg := vpnAdmissionRow{"registrable_domain": "vendor.net", "rdap": map[string]any{"status": "registered", "domain_status": []any{"expired"}}}
	if len(r.registry(reg, "vendor.net")) != 1 || len(r.registry(reg, "api.vendor.net")) != 0 {
		t.Fatal("registry scope")
	}
}
func TestParkingFingerprintsRegistryInvalid(t *testing.T) {
	p := filepath.Join(t.TempDir(), "registry.json")
	if err := os.WriteFile(p, []byte(`{"schema_version":1,"categories":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readParkingRegistry(p); err == nil {
		t.Fatal("invalid registry accepted")
	}
}
