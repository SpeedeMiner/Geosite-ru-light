package main

import (
	"encoding/json"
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

// Construct exact trees independently of Git's merge strategy. Equal trees
// on different branches must retain the first matching parent's provenance.
func TestPromotionReceiptGraph(t *testing.T) {
	t.Chdir(t.TempDir())
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("git", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("config", "user.name", "Test")
	git("config", "user.email", "test@example.org")
	git("config", "core.filemode", "true")
	const dir = "receipts"
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	commit := func(label, values string, parents ...string) string {
		t.Helper()
		for i, v := range values {
			path := dir + "/" + string(rune('a'+i))
			if v == '-' {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				continue
			}
			if err := os.WriteFile(path, []byte{byte(v)}, 0644); err != nil {
				t.Fatal(err)
			}
		}
		git("add", "-A")
		if label == "mode" {
			git("update-index", "--chmod=+x", dir+"/a")
		}
		args := []string{"commit-tree", git("write-tree"), "-m", label}
		for _, p := range parents {
			args = append(args, "-p", p)
		}
		return git(args...)
	}
	base := commit("root", "0000")
	left := commit("left", "1100", base)
	right := commit("right", "2020", base)
	third := commit("third", "1033", base)
	crossA := commit("crossA", "1120", left, right)
	crossB := commit("crossB", "2120", right, left)
	oct := commit("octopus", "1123", right, left, third)
	resolved := commit("resolved", "4123", crossA, crossB, oct)
	deleted := commit("deleted", "-123", resolved)
	restored := commit("restored", "4123", deleted)
	mode := commit("mode", "4123", restored)
	for _, tip := range []string{base, crossA, crossB, oct, resolved, deleted, restored, mode, commit("same", "4123", mode, resolved, restored)} {
		trace := filepath.Join(t.TempDir(), "trace")
		t.Setenv("GIT_TRACE2_EVENT", trace)
		rows, err := promotionReceiptList(tip, dir)
		t.Setenv("GIT_TRACE2_EVENT", "")
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(trace)
		if err != nil {
			t.Fatal(err)
		}
		var calls []string
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			var event struct {
				Event string
				Argv  []string
			}
			if err := json.Unmarshal([]byte(line), &event); err != nil {
				t.Fatal(err)
			}
			if event.Event == "start" {
				calls = append(calls, event.Argv[1])
			}
		}
		if strings.Join(calls, " ") != "ls-tree log cat-file" || !strings.Contains(string(data), `"cat-file","--batch"`) {
			t.Fatalf("unexpected commands %v", calls)
		}
		paths := strings.Split(git("ls-tree", "-r", "--name-only", tip), "\n")
		if len(rows) != len(paths) {
			t.Fatalf("wrong row count %v", rows)
		}
		for i, path := range paths {
			want := promotionReceiptFile{path, git("log", "-1", "--format=%H", tip, "--", path), git("show", tip+":"+path)}
			if rows[i] != want {
				t.Fatalf("%s: got %+v want %+v", tip, rows[i], want)
			}
		}
	}
}
