package formats

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMRSTypedRoundTrip(t *testing.T) {
	r := rules{Full: map[string]bool{"example.org": true}, Roots: map[string]bool{"example.org": true, "xn--p1ai": true}}
	lines, err := mrsLines(r)
	if err != nil || lines != "example.org\n+.example.org\n+.xn--p1ai\n" {
		t.Fatalf("%q %v", lines, err)
	}
	if _, err = mrsRoundTrip("RU", r, "+.xn--p1ai\r\n+.example.org\nexample.org\n"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"+.xn--p1ai\n+.example.org\n", "+.xn--p1ai\nexample.org\nexample.org\n", "example.org\n+.example.org\n+.xn--p1ai\nforeign.example\n", "+.example.org\n+.xn--p1ai\n+.example.org\n", "example.org\n+.example.org\n+.xn--p1ai\n# comment\n", "example.org\n+.example.org\n+.xn--p1ai\n\n"} {
		if _, err = mrsRoundTrip("RU", r, bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	for _, host := range []string{"+.example.com", ".example.com", "*.example.com", "x..com", "x.com\ny.com", "#comment", " x.com"} {
		if _, err = mrsLines(rules{Full: map[string]bool{host: true}}); err == nil {
			t.Fatalf("accepted %q", host)
		}
	}
}

func TestFormatDecoderRequiresTypedRUAndBlock(t *testing.T) {
	ru := candidateSite("RU", typedRule(3, "Example.org"), typedRule(2, "xn--p1ai"))
	block := candidateSite("BLOCK", typedRule(2, "example.net"))
	raw := append(append([]byte{}, ru...), block...)
	path := filepath.Join(t.TempDir(), "fixture.dat")
	write := func(b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(raw)
	got, err := formatCategories(path)
	if err != nil || !got["RU"].Full["Example.org"] {
		t.Fatalf("original typed host lost: %v", err)
	}
	if _, err = decodeCandidate(path); err == nil {
		t.Fatal("candidate gate no longer requires canonical input")
	}
	for _, bad := range [][]byte{ru, block, raw[:len(raw)-1], append(append([]byte{}, raw...), ru...), append(append([]byte{}, raw...), candidateSite("OTHER", typedRule(0, "example.org"))...), append(append([]byte{}, raw...), candidateSite("OTHER", append(typedRule(3, "example.org"), wireBytes(3, nil)...))...)} {
		write(bad)
		if _, err = formatCategories(path); err == nil {
			t.Fatal("invalid format DAT accepted")
		}
	}
}

func TestMRSStagingRejectsInvalidWorkersAndReferenceMismatch(t *testing.T) {
	t.Setenv("GEOSITE_ROUTING_ASSERTIONS", "")
	compiler := filepath.Join(t.TempDir(), "mihomo")
	script := `#!/bin/sh
set -eu
case "$3" in
 text) cp "$4" "$5"; case "$5" in */reference/*) printf '\n' >> "$5";; esac;;
 mrs) sed '/^$/d' "$4" > "$5";;
 *) exit 1;;
esac
`
	if err := os.WriteFile(compiler, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	cats := map[string]rules{"RU": {Full: map[string]bool{"example.org": true}}, "BLOCK": {Roots: map[string]bool{"blocked.example": true}}}
	out := t.TempDir()
	for _, workers := range []int{0, 5} {
		if err := buildMRS(cats, compiler, out, workers, false); err == nil {
			t.Fatal("invalid workers accepted")
		}
	}
	if err := buildMRS(cats, compiler, out, 2, true); err == nil || !strings.Contains(err.Error(), "differ from reference") {
		t.Fatalf("expected byte mismatch, got %v", err)
	}
	entries, err := os.ReadDir(out)
	if err != nil || len(entries) != 0 {
		t.Fatalf("partial output: %v %v", entries, err)
	}
}

func TestFormatGoldenAssertions(t *testing.T) {
	r := rules{Full: map[string]bool{"exact.example": true}, Roots: map[string]bool{"xn--p1ai": true}}
	if !matchesFormatAssertion("exact.example", r) || matchesFormatAssertion("sub.exact.example", r) || !matchesFormatAssertion("foo.xn--p1ai", r) || matchesFormatAssertion("notxn--p1ai", r) {
		t.Fatal("golden exact/suffix semantics changed")
	}
	path := filepath.Join(t.TempDir(), "assertions.json")
	var negatives []string
	for i := 0; i < 48; i++ {
		negatives = append(negatives, fmt.Sprintf("\"other%d.example\"", i))
	}
	raw := `{"must_match_ru":["exact.example","foo.xn--p1ai"],"must_not_match_ru":[` + strings.Join(negatives, ",") + `]}`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkFormatAssertions(path, r, "fixture"); err != nil {
		t.Fatal(err)
	}
	delete(r.Full, "exact.example")
	if err := checkFormatAssertions(path, r, "fixture"); err == nil || !strings.Contains(err.Error(), "missing RU coverage") {
		t.Fatalf("missing golden match passed: %v", err)
	}
	r.Full["exact.example"] = true
	r.Roots["example"] = true
	if err := checkFormatAssertions(path, r, "fixture"); err == nil || !strings.Contains(err.Error(), "forbidden RU coverage") {
		t.Fatalf("forbidden golden match passed: %v", err)
	}
	raw = strings.Replace(raw, `"other1.example"`, `"other0.example"`, 1)
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkFormatAssertions(path, r, "fixture"); err == nil || !strings.Contains(err.Error(), "duplicate assertion") {
		t.Fatalf("duplicate golden fixture accepted: %v", err)
	}
}
