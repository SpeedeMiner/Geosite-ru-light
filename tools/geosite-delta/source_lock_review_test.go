package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProtectedRUTLD(t *testing.T) {
	for _, domain := range []string{"ru", "service.ru", "api.service.su", "пример.рф", "service.xn--p1ai"} {
		if !protectedRUTLD(domain) {
			t.Errorf("%q should be protected", domain)
		}
	}
	for _, domain := range []string{"example.com", "service.ru.example", "service.su.example"} {
		if protectedRUTLD(domain) {
			t.Errorf("%q should not be protected", domain)
		}
	}
}

func TestSourceLockReviewPartitionsAdditionsAndFailsOnLoss(t *testing.T) {
	root := t.TempDir()
	current := filepath.Join(root, "current.dat")
	candidate := filepath.Join(root, "candidate.dat")
	safe := filepath.Join(root, "safe.txt")
	external := filepath.Join(root, "external.jsonl")
	if err := os.WriteFile(current, append(candidateSite("RU", typedRule(3, "old.ru")), candidateSite("BLOCK", typedRule(3, "blocked.example"))...), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(candidate, append(candidateSite("RU", typedRule(3, "old.ru"), typedRule(3, "added.ru"), typedRule(3, "research.example")), candidateSite("BLOCK", typedRule(3, "blocked.example"))...), 0600); err != nil {
		t.Fatal(err)
	}
	if err := sourceLockReview([]string{current, candidate, safe, external}); err != nil {
		t.Fatal(err)
	}
	gotSafe, err := os.ReadFile(safe)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotSafe) != "full:added.ru\n" {
		t.Fatalf("safe additions = %q", gotSafe)
	}
	gotExternal, err := os.ReadFile(external)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotExternal), `"domain":"research.example"`) {
		t.Fatalf("external queue input = %q", gotExternal)
	}
	if err := os.WriteFile(candidate, candidateSite("RU", typedRule(3, "added.ru")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := sourceLockReview([]string{current, candidate, safe, external}); err == nil {
		t.Fatal("expected coverage loss to fail")
	}
}
