package journal

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestJournalStateReadFaults(t *testing.T) {
	revision := strings.Repeat("1", 40)
	raw := []byte("{\n  \"schema_version\": 1, \"domains\": {}\n}\n")
	for _, c := range []struct {
		name, entry, history, size string
		existing                   bool
		want                       []byte
		err                        string
	}{
		{"new seed missing", "", "", "", false, nil, ""},
		{"legacy no seed", "", "", "", true, nil, ""},
		{"deleted seed", "", revision, "", true, nil, "lost historical state"},
		{"symlink", "120000 blob " + revision + "\t" + JournalStatePath, "", "", true, nil, "unexpected state file type"},
		{"oversized", "100644 blob " + revision + "\t" + JournalStatePath, "", "16777217", true, nil, "size limit"},
		{"empty blob", "100644 blob " + revision + "\t" + JournalStatePath, "", "0", true, nil, "size limit"},
		{"changed bytes", "100644 blob " + revision + "\t" + JournalStatePath, "", "1", true, nil, "size mismatch"},
		{"exact bytes", "100644 blob " + revision + "\t" + JournalStatePath, "", fmt.Sprint(len(raw)), true, raw, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			git := func(_ []string, _ []byte, _ int, args ...string) ([]byte, error) {
				switch args[0] {
				case "ls-tree":
					if !reflect.DeepEqual(args, []string{"ls-tree", revision, "--", JournalStatePath}) {
						t.Fatal(args)
					}
					return []byte(c.entry), nil
				case "log":
					if !c.existing || !reflect.DeepEqual(args, []string{"log", "-1", "--format=%H", revision, "--", JournalStatePath}) {
						t.Fatal(args)
					}
					return []byte(c.history), nil
				case "cat-file":
					if args[2] != revision+":"+JournalStatePath {
						t.Fatal(args)
					}
					if args[1] == "-s" {
						return []byte(c.size), nil
					}
					return raw, nil
				default:
					t.Fatal(args)
					return nil, nil
				}
			}
			got, err := JournalStateRead(git, revision, c.existing)
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("expected %s got %v", c.err, err)
				}
			} else if err != nil || !bytes.Equal(got, c.want) {
				t.Fatalf("%q %v", got, err)
			}
		})
	}
}

func TestJournalStatePrivateIndexAndReadback(t *testing.T) {
	parent, Blob, tree, commit := strings.Repeat("1", 40), strings.Repeat("2", 40), strings.Repeat("3", 40), strings.Repeat("4", 40)
	raw := []byte("{\n  \"schema_version\": 1, \"domains\": {}\n}\n")
	for _, failure := range []string{"", "read-tree", "hash-object", "update-index", "write-tree", "commit-tree", "diff", "ls-tree", "cat-file", "changed path", "changed blob"} {
		t.Run(failure, func(t *testing.T) {
			calls := []string{}
			var stored []byte
			git := func(env []string, input []byte, _ int, args ...string) ([]byte, error) {
				op := args[0]
				calls = append(calls, op)
				if failure == op {
					return nil, fmt.Errorf("injected %s", op)
				}
				if len(calls) <= 5 && (len(env) != 5 || !strings.HasPrefix(env[0], "GIT_INDEX_FILE=") || env[2] != "GIT_AUTHOR_EMAIL="+JournalStateBot) {
					t.Fatalf("unsafe private index env: %v", env)
				}
				switch op {
				case "read-tree":
					if !reflect.DeepEqual(args, []string{"read-tree", parent}) {
						t.Fatal(args)
					}
				case "hash-object":
					if !bytes.Equal(input, raw) {
						t.Fatal("state bytes changed")
					}
					stored = bytes.Clone(input)
					return []byte(Blob + "\n"), nil
				case "update-index":
					if !reflect.DeepEqual(args, []string{"update-index", "--add", "--cacheinfo", "100644," + Blob + "," + JournalStatePath}) {
						t.Fatal(args)
					}
				case "write-tree":
					return []byte(tree + "\n"), nil
				case "commit-tree":
					if !reflect.DeepEqual(args, []string{"commit-tree", tree, "-p", parent, "-m", JournalStateMessage}) {
						t.Fatal(args)
					}
					return []byte(commit + "\n"), nil
				case "diff":
					if !reflect.DeepEqual(args, []string{"diff", "--name-only", parent, commit}) {
						t.Fatal(args)
					}
					if failure == "changed path" {
						return []byte(JournalStatePath + "\nother"), nil
					}
					return []byte(JournalStatePath + "\n"), nil
				case "ls-tree":
					if args[1] != commit {
						t.Fatal(args)
					}
					return []byte("100644 blob " + Blob + "\t" + JournalStatePath + "\n"), nil
				case "cat-file":
					if args[2] != commit+":"+JournalStatePath {
						t.Fatal(args)
					}
					if args[1] == "-s" {
						return []byte(fmt.Sprint(len(stored))), nil
					}
					if failure == "changed blob" {
						stored[0] = 'x'
					}
					return stored, nil
				default:
					t.Fatal(args)
				}
				return nil, nil
			}
			got, e := JournalStateWrite(git, parent, fingerprintSHA(raw), raw)
			if failure == "" {
				if e != nil || got != commit || len(calls) != 9 {
					t.Fatalf("%s %v %v", got, e, calls)
				}
			} else if e == nil || got != "" {
				t.Fatalf("failure accepted: %s %v", got, e)
			}
		})
	}
	if _, e := JournalStateWrite(func([]string, []byte, int, ...string) ([]byte, error) {
		t.Fatal("digest mismatch reached Git")
		return nil, nil
	}, parent, strings.Repeat("0", 64), raw); e == nil {
		t.Fatal("bad digest")
	}
}

func TestJournalStateTipAndNormalPush(t *testing.T) {
	tip := strings.Repeat("a", 40)
	for _, fail := range []string{"", "fetch", "ref", "author", "diff"} {
		calls := 0
		git := func(_ []string, _ []byte, _ int, args ...string) ([]byte, error) {
			calls++
			switch args[0] {
			case "-c":
				if !reflect.DeepEqual(args[4:], []string{"fetch", "--no-tags", "origin", JournalStateRef}) {
					t.Fatal(args)
				}
				if fail == "fetch" {
					return nil, fmt.Errorf("failure")
				}
				return nil, nil
			case "rev-parse":
				if fail == "ref" {
					return []byte(strings.Repeat("b", 40)), nil
				}
				return []byte(tip + "\n"), nil
			case "show":
				if fail == "author" {
					return []byte("other"), nil
				}
				return []byte(JournalStateBot + "\n" + JournalStateMessage + "\n"), nil
			case "diff":
				if fail == "diff" {
					return []byte("other"), nil
				}
				return []byte(JournalStatePath + "\n"), nil
			default:
				t.Fatal(args)
				return nil, nil
			}
		}
		e := JournalStateTip(git, tip)
		if (fail == "") != (e == nil) {
			t.Fatalf("%s: %v", fail, e)
		}
		expected := map[string]int{"": 4, "fetch": 1, "ref": 2, "author": 3, "diff": 4}[fail]
		if calls != expected {
			t.Fatalf("%s calls=%d", fail, calls)
		}
	}
	var out bytes.Buffer
	if e := journalStateCommand([]string{"state-push", tip}, strings.NewReader(""), &out, func(_ []string, _ []byte, _ int, args ...string) ([]byte, error) {
		if !reflect.DeepEqual(args[4:], []string{"push", "origin", tip + ":" + JournalStateRef}) {
			t.Fatal("State persistence must remain ordinary fast-forward", args)
		}
		return nil, nil
	}); e != nil {
		t.Fatal(e)
	}
}
