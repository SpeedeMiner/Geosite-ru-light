package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestVPNTrafficProvenanceMerge(t *testing.T) {
	old := vpnAdmissionRow{"evidence": "first", "matched_core_asns": []any{"AS2"}, "first_seen_at": "2026-12-01", "first_source": "original"}
	incoming := vpnAdmissionRow{"evidence": "second", "matched_core_asns": []any{"AS1", "AS2"}, "first_seen_at": "2026-12-02", "first_source": "traffic"}
	got := vpnMergeQueueProvenance(old, incoming)
	if got["evidence"] != "first; second" || !reflect.DeepEqual(got["matched_core_asns"], []string{"AS1", "AS2"}) || got["first_source"] != "original" {
		t.Fatalf("lost provenance: %#v", got)
	}
	if again := vpnMergeQueueProvenance(got, incoming); again["evidence"] != "first; second" {
		t.Fatalf("repeated evidence: %#v", again)
	}
}

func TestVPNTrafficCandidates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic.tsv")
	if got, err := vpnTrafficCandidates(path); err != nil || len(got) != 0 {
		t.Fatalf("missing: %v %v", got, err)
	}
	for _, tc := range []struct {
		name, input string
		valid       bool
	}{
		{"valid", " # comment\r\nexample.net\t  documented purpose  \r\n", true},
		{"duplicate", "example.net\tdocumented purpose\nexample.net\tsecond purpose\n", false},
		{"missing tab", "example.net documented purpose", false},
		{"short rationale", "example.net\tshort", false},
		{"uppercase", "Example.net\tdocumented purpose", false},
		{"compact", "example.ru\tdocumented purpose", false},
		{"local", "example.local\tdocumented purpose", false},
		{"numeric tld", "example.123\tdocumented purpose", false},
		{"bad label", "-example.net\tdocumented purpose", false},
		{"invalid UTF8", "example.net\tdocumented \xff purpose", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tc.input), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := vpnTrafficCandidates(path)
			if (err == nil) != tc.valid {
				t.Fatalf("got %v, %v", got, err)
			}
			if tc.valid && got["example.net"] != "documented purpose" {
				t.Fatalf("rationale: %v", got)
			}
		})
	}
}
