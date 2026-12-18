package main

import (
	"strings"
	"testing"
)

func TestRegistrationPSLPinnedSnapshotAndSections(t *testing.T) {
	data, err := registrationPSLLoad()
	if err != nil {
		t.Fatal(err)
	}
	if data.icann == nil || data.full == nil {
		t.Fatal("missing PSL trie")
	}
	for _, tc := range []struct{ host, want string }{
		{"one.two.example.co.uk", "example.co.uk"},
		{"tenant.github.io", "github.io"},
		{"a.www.ck", "www.ck"},
		{"www.ck", "www.ck"},
		{"x.ck", ""},
		{"co.uk", ""},
		{"name.ru", ""},
		{"unknown.invalidtld", ""},
	} {
		rows, err := registrationPSLResolve([]string{tc.host})
		if err != nil {
			t.Fatalf("%s: %v", tc.host, err)
		}
		got := ""
		if rows[tc.host].Root != nil {
			got = *rows[tc.host].Root
		}
		if got != tc.want {
			t.Errorf("%s: got root %q want %q", tc.host, got, tc.want)
		}
	}
	for _, host := range []string{"github.io", "co.uk", "com.ru", "x.ck"} {
		rows, err := registrationPSLResolve([]string{host})
		if err != nil {
			t.Fatal(err)
		}
		if !rows[host].SharedZone {
			t.Errorf("%s should be a full PSL shared zone", host)
		}
	}
	for _, host := range []string{"tenant.github.io", "example.co.uk", "www.ck", "a.www.ck"} {
		rows, err := registrationPSLResolve([]string{host})
		if err != nil {
			t.Fatal(err)
		}
		if rows[host].SharedZone {
			t.Errorf("%s must not be a public suffix", host)
		}
	}
}

func TestRegistrationPSLBoundariesAndMalformedInventory(t *testing.T) {
	if _, err := registrationPSLResolve(make([]string, registrationPSLMaxHosts+1)); err == nil {
		t.Fatal("host cap ignored")
	}
	if _, err := registrationPSLResolve([]string{"example.com", "example.com"}); err == nil {
		t.Fatal("duplicate accepted")
	}
	if _, err := registrationPSLResolve([]string{"Example.com"}); err == nil {
		t.Fatal("noncanonical host accepted")
	}
	if _, err := registrationPSLParse([]byte("// ===BEGIN ICANN DOMAINS===\ncom\n// ===END ICANN DOMAINS===\n")); err == nil {
		t.Fatal("partial inventory accepted")
	}
	if registrationPSLSuffix(nil, "example.com", true) != "" {
		t.Fatal("nil strict PSL accepted")
	}
	if !strings.Contains(registrationPSLSHA256, "c1e3aa6a") {
		t.Fatal("unexpected snapshot pin")
	}
}
