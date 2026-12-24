package journal

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestJournalRemoteExactLeaseShapes(t *testing.T) {
	r, _, _ := journalReleaseFixture()
	r["base_state"] = strings.Repeat("3", 40)
	r["target_state"] = strings.Repeat("4", 40)
	canonical, err := stateCodecCanonical(r)
	if err != nil {
		t.Fatal(err)
	}
	tx := fingerprintSHA(canonical)
	commit, done := strings.Repeat("5", 40), strings.Repeat("6", 40)
	ref, completed := JournalTransactionPrefix+tx, JournalCompletedPrefix+tx
	cases := []struct {
		mode  string
		extra map[string]any
		args  []string
	}{
		{"remote-prepare", map[string]any{"activate": false}, []string{"push", "--force-with-lease=" + ref + ":", "origin", commit + ":" + ref}},
		{"remote-prepare", map[string]any{"activate": true}, []string{"push", "--atomic", "--force-with-lease=" + ref + ":", "--force-with-lease=" + JournalActiveRef + ":", "origin", commit + ":" + ref, commit + ":" + JournalActiveRef}},
		{"remote-apply", nil, []string{"push", "--atomic", "--force-with-lease=" + JournalMainRef + ":" + JournalString(r["base_main"]), "--force-with-lease=" + JournalStateRef + ":" + JournalString(r["base_state"]), "origin", JournalString(r["target_main"]) + ":" + JournalMainRef, JournalString(r["target_state"]) + ":" + JournalStateRef}},
		{"remote-complete", map[string]any{"done": done}, []string{"push", "--atomic", "--force-with-lease=" + completed + ":", "--force-with-lease=" + JournalActiveRef + ":" + commit, "origin", done + ":" + completed, ":" + JournalActiveRef}},
	}
	for _, c := range cases {
		t.Run(fmt.Sprint(c.mode, c.extra), func(t *testing.T) {
			q := map[string]any{"record": r, "tx": tx, "commit": commit}
			maps.Copy(q, c.extra)
			for _, failure := range []bool{false, true} {
				calls := 0
				git := func(env []string, input []byte, limit int, args ...string) ([]byte, error) {
					calls++
					want := append([]string{"-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential"}, c.args...)
					if !reflect.DeepEqual(want, args) || env != nil || input != nil || limit != 64*1024 {
						t.Fatalf("unexpected transport %v", args)
					}
					if failure {
						return nil, fmt.Errorf("private stderr or lost ack")
					}
					return nil, nil
				}
				out, e := journalRemoteRequest(c.mode, q, git)
				if calls != 1 {
					t.Fatalf("push calls=%d, no retry/fallback permitted", calls)
				}
				if failure {
					if e == nil || e.Error() != "git push failed" {
						t.Fatalf("unsafe failure: %v", e)
					}
				} else if e != nil || out != true {
					t.Fatalf("%v %v", out, e)
				}
			}
			for _, change := range []map[string]any{{"tx": strings.Repeat("0", 64)}, {"commit": "--force"}, {"origin": "attacker"}} {
				bad := maps.Clone(q)
				maps.Copy(bad, change)
				if _, e := journalRemoteRequest(c.mode, bad, func([]string, []byte, int, ...string) ([]byte, error) {
					t.Fatal("invalid request reached Git")
					return nil, nil
				}); e == nil {
					t.Fatal("invalid request accepted")
				}
			}
		})
	}
}

func TestJournalRemoteRefReadAndPhase(t *testing.T) {
	r, _, _ := journalReleaseFixture()
	base, target := r["base_main"], r["target_main"]
	cases := []struct {
		m, s any
		want string
	}{{base, base, "PREPARED"}, {target, base, "MAIN_COMMITTED"}, {target, target, "BOTH_COMMITTED_UNVERIFIED"}, {base, target, "REF_CONFLICT"}, {nil, base, "REF_CONFLICT"}, {target, nil, "REF_CONFLICT"}, {nil, nil, "REF_CONFLICT"}}
	for _, c := range cases {
		if got, e := journalRemotePhase(r, c.m, c.s); e != nil || got != c.want {
			t.Fatalf("%v %v: %s %v", c.m, c.s, got, e)
		}
	}
	for _, ref := range []string{"--help", "refs/heads/unrelated", JournalTransactionPrefix + "*", JournalCompletedPrefix + strings.Repeat("A", 64)} {
		if _, e := JournalRemoteRead(func([]string, []byte, int, ...string) ([]byte, error) {
			t.Fatal("invalid ref reached git")
			return nil, nil
		}, ref); e == nil {
			t.Fatal("invalid ref accepted")
		}
	}
	for _, row := range []string{"", JournalString(base) + "\t" + JournalMainRef + "\nextra", JournalString(base) + "\t" + JournalStateRef + "\n", "invalid\t" + JournalMainRef + "\n", JournalString(base) + "\t" + JournalMainRef + "\n" + JournalString(target) + "\t" + JournalMainRef + "\n"} {
		if _, e := JournalRemoteRead(func([]string, []byte, int, ...string) ([]byte, error) { return []byte(row), nil }, JournalMainRef); e == nil {
			t.Fatalf("invalid ref response accepted: %q", row)
		}
	}
	calls := 0
	git := func(_ []string, _ []byte, _ int, args ...string) ([]byte, error) {
		refs := []string{JournalMainRef, JournalStateRef}
		if calls >= len(refs) {
			t.Fatal("extra read")
		}
		ref := refs[calls]
		calls++
		if !reflect.DeepEqual(args[4:], []string{"ls-remote", "--exit-code", "--refs", "origin", ref}) {
			t.Fatal(args)
		}
		return []byte(JournalString(target) + "\t" + ref + "\n"), nil
	}
	if got, e := journalRemoteRequest("remote-Observe", map[string]any{"record": r}, git); e != nil || got != "BOTH_COMMITTED_UNVERIFIED" || calls != 2 {
		t.Fatalf("%v %v %d", got, e, calls)
	}
	if _, e := journalRemoteRequest("remote-fetch", map[string]any{"ref": JournalReleaseRef}, func(_ []string, _ []byte, _ int, args ...string) ([]byte, error) {
		if !reflect.DeepEqual(args[4:], []string{"fetch", "--no-tags", "origin", JournalReleaseRef}) {
			t.Fatal(args)
		}
		return nil, nil
	}); e != nil {
		t.Fatal(e)
	}
}

func TestJournalRemoteExitCodeBoundary(t *testing.T) {
	// No local repository or network: exercise the actual subprocess boundary
	// with a fake Git executable that returns precise transport outcomes.
	dir := t.TempDir()
	p := filepath.Join(dir, "git")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, c := range []struct {
		script string
		want   any
		err    string
	}{
		{"exit 2", nil, ""},
		{"exit 128", nil, "git ls-remote failed (128)"},
		{"exit 0", nil, "invalid remote ref"},
		{"printf '%s\\t%s\\n' '" + strings.Repeat("1", 40) + "' '" + JournalActiveRef + "'", strings.Repeat("1", 40), ""},
	} {
		if e := os.WriteFile(p, []byte("#!/bin/sh\n"+c.script+"\n"), 0755); e != nil {
			t.Fatal(e)
		}
		out, e := JournalRemoteRead(JournalGitCommand, JournalActiveRef)
		if out != c.want || (c.err == "" && e != nil) || (c.err != "" && (e == nil || e.Error() != c.err)) {
			t.Fatalf("script %s got %v %v", c.script, out, e)
		}
	}
}
