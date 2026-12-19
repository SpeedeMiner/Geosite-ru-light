package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResearchQueueExcludesTrailingDotCompactRoot(t *testing.T) {
	dir := t.TempDir()
	report, output := filepath.Join(dir, "report.md"), filepath.Join(dir, "queue.tsv")
	data := "| `example.ru.` | manual_review_uncovered | unreviewed | source | warning | extra |\n| `example.com` | manual_review_uncovered | unreviewed | source | warning | extra |\n"
	if err := os.WriteFile(report, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := researchQueue(report, output); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "example.ru") || !strings.Contains(string(raw), "example.com") {
		t.Fatalf("unexpected queue: %s", raw)
	}
}
