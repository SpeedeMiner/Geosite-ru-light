package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPromotionReceiptList(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(func() {
		_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err == nil {
				_ = os.Chmod(path, 0700)
			}
			return nil
		})
	})
	git := func(args ...string) string {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = dir
		b, e := c.CombinedOutput()
		if e != nil {
			t.Fatalf("git %v: %v %s", args, e, b)
		}
		return strings.TrimSpace(string(b))
	}
	git("init", "-q")
	git("config", "user.name", "Fixture")
	git("config", "user.email", "fixture@example.test")
	prefix := "data/auto-promotion-receipts"
	if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(prefix)), 0755); err != nil {
		t.Fatal(err)
	}
	first := prefix + "/" + strings.Repeat("a", 40) + ".json"
	second := prefix + "/" + strings.Repeat("b", 40) + ".json"
	write := func(p, s string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(p)), []byte(s), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write(first, "{\"one\":1}\n")
	git("add", ".")
	git("commit", "-qm", "first")
	firstSHA := git("rev-parse", "HEAD")
	write(second, "{\"two\":2}\n")
	git("add", ".")
	git("commit", "-qm", "second")
	secondSHA := git("rev-parse", "HEAD")
	branch := git("symbolic-ref", "--short", "HEAD")
	git("checkout", "-qb", "fixture-branch")
	write(first, "{\"one\":3}\n")
	git("add", ".")
	git("commit", "-qm", "branch change")
	git("checkout", "-q", branch)
	write(second, "{\"two\":4}\n")
	git("add", ".")
	git("commit", "-qm", "main change")
	git("merge", "--no-ff", "-qm", "merge fixture", "fixture-branch")
	write(first, "{\"one\":5}\n")
	git("add", ".")
	git("commit", "-qm", "post merge change")
	firstSHA = git("log", "-1", "--format=%H", "HEAD", "--", first)
	secondSHA = git("log", "-1", "--format=%H", "HEAD", "--", second)
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(old)
	rows, err := promotionReceiptList("HEAD", prefix)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0] != (promotionReceiptFile{first, firstSHA, "{\"one\":5}\n"}) || rows[1] != (promotionReceiptFile{second, secondSHA, "{\"two\":4}\n"}) {
		t.Fatalf("%+v", rows)
	}
}
func TestPromotionReceiptHistoryMergeOurs(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(func() {
		_ = filepath.Walk(dir, func(p string, i os.FileInfo, e error) error {
			if e == nil {
				_ = os.Chmod(p, 0700)
			}
			return nil
		})
	})
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		b, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatalf("git %v: %v %s", args, e, b)
		}
		return strings.TrimSpace(string(b))
	}
	git("init", "-q")
	git("config", "user.name", "Fixture")
	git("config", "user.email", "fixture@example.test")
	prefix := "data/auto-promotion-receipts"
	if e := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(prefix)), 0700); e != nil {
		t.Fatal(e)
	}
	a := prefix + "/" + strings.Repeat("a", 40) + ".json"
	b := prefix + "/" + strings.Repeat("b", 40) + ".json"
	write := func(p, text string) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(dir, filepath.FromSlash(p)), []byte(text), 0600); e != nil {
			t.Fatal(e)
		}
	}
	write(a, "{\"source\":\"main\"}\n")
	write(b, "{}\n")
	git("add", ".")
	git("commit", "-qm", "base")
	branch := git("symbolic-ref", "--short", "HEAD")
	git("checkout", "-qb", "other")
	write(a, "{\"source\":\"other\"}\n")
	git("add", ".")
	git("commit", "-qm", "discarded")
	discardedSHA := git("rev-parse", "HEAD")
	git("checkout", "-q", branch)
	write(b, "{\"updated\":true}\n")
	git("add", ".")
	git("commit", "-qm", "main update")
	git("merge", "-s", "ours", "-qm", "merge ours", "other")
	shaA := git("log", "-1", "--format=%H", "HEAD", "--", a)
	shaB := git("log", "-1", "--format=%H", "HEAD", "--", b)
	// A full directory traversal includes the discarded side-branch update.
	// Its first appearance cannot substitute for the path-specific log.
	history := git("log", "--full-history", "--topo-order", "--format=COMMIT:%H", "--name-only", "HEAD", "--", prefix)
	seen := ""
	naive := ""
	for _, line := range strings.Split(history, "\n") {
		if strings.HasPrefix(line, "COMMIT:") {
			seen = strings.TrimPrefix(line, "COMMIT:")
			continue
		}
		if line == a && naive == "" {
			naive = seen
		}
	}
	if naive != discardedSHA || naive == shaA {
		t.Fatalf("fixture did not expose path simplification: batch=%s path=%s discarded=%s", naive, shaA, discardedSHA)
	}
	old, e := os.Getwd()
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chdir(dir); e != nil {
		t.Fatal(e)
	}
	defer os.Chdir(old)
	rows, e := promotionReceiptList("HEAD", prefix)
	if e != nil {
		t.Fatal(e)
	}
	if len(rows) != 2 || rows[0] != (promotionReceiptFile{a, shaA, "{\"source\":\"main\"}\n"}) || rows[1] != (promotionReceiptFile{b, shaB, "{\"updated\":true}\n"}) {
		t.Fatalf("bad merge history: %+v", rows)
	}
}
