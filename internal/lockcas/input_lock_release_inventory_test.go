package lockcas

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestReleaseInventory(t *testing.T) {
	release := `{"tag_name":"locked-inputs-cas","draft":false,"prerelease":true,"id":123}`
	first := `{"name":"sha256-` + strings.Repeat("a", 64) + `","id":1,"size":0,"state":"uploaded","extra":{"x":42}}`
	second := `{"name":"lock-` + strings.Repeat("b", 64) + `.json","id":2,"size":10}`
	valid := `[[` + first + `],[` + second + `]]`
	for _, tc := range []struct {
		name, metadata, pages string
		calls                 int
		want                  []json.RawMessage
	}{
		{"valid", release, valid, 2, []json.RawMessage{json.RawMessage(first), json.RawMessage(second)}},
		{"empty", release, `[[]]`, 2, []json.RawMessage{}},
		{"wrong-tag", strings.Replace(release, "locked-inputs-cas", "other", 1), valid, 1, nil},
		{"draft", strings.Replace(release, `"draft":false`, `"draft":true`, 1), valid, 1, nil},
		{"missing-draft", strings.Replace(release, `"draft":false,`, "", 1), valid, 1, nil},
		{"not-prerelease", strings.Replace(release, `"prerelease":true`, `"prerelease":false`, 1), valid, 1, nil},
		{"invalid-release-id", strings.Replace(release, `123`, `true`, 1), valid, 1, nil},
		{"duplicate-name", ``, `[[` + first + `],[` + strings.Replace(first, `"id":1`, `"id":3`, 1) + `]]`, 2, nil},
		{"duplicate-id", ``, `[[` + first + `,` + strings.Replace(second, `"id":2`, `"id":1`, 1) + `]]`, 2, nil},
		{"missing-size", ``, `[[` + strings.Replace(first, `"size":0,`, "", 1) + `]]`, 2, nil},
		{"invalid-size", ``, `[[` + strings.Replace(first, `"size":0`, `"size":true`, 1) + `]]`, 2, nil},
		{"negative-size", ``, `[[` + strings.Replace(first, `"size":0`, `"size":-1`, 1) + `]]`, 2, nil},
		{"invalid-name", ``, `[[` + strings.Replace(first, "sha256-", "../", 1) + `]]`, 2, nil},
		{"null-page", ``, `[null]`, 2, nil},
		{"null-pages", ``, `null`, 2, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metadata := tc.metadata
			if metadata == "" {
				metadata = release
			}
			calls := 0
			got, err := releaseInventory(func(args ...string) ([]byte, error) {
				calls++
				if calls == 1 {
					if !reflect.DeepEqual(args, []string{"api", releaseCASAPI + "/tags/" + releaseCASTag}) {
						t.Fatalf("unexpected metadata args: %v", args)
					}
					return []byte(metadata), nil
				}
				if !reflect.DeepEqual(args, []string{"api", "--paginate", "--slurp", releaseCASAPI + "/123/assets?per_page=100"}) {
					t.Fatalf("unexpected pagination args: %v", args)
				}
				return []byte(tc.pages), nil
			})
			if calls != tc.calls || (err == nil) != (tc.want != nil) || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("calls=%d, got=%s, err=%v", calls, got, err)
			}
		})
	}
	failure := errors.New("transport")
	for _, failedCall := range []int{1, 2} {
		calls := 0
		got, err := releaseInventory(func(...string) ([]byte, error) {
			calls++
			if calls == failedCall {
				return nil, failure
			}
			return []byte(release), nil
		})
		if got != nil || !errors.Is(err, failure) || calls != failedCall {
			t.Fatalf("transport failure: %v %v %d", got, err, calls)
		}
	}
}

func TestReleaseInventoryWriterGuard(t *testing.T) {
	env := map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": releaseCASRepo, "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_WORKFLOW_REF": releaseCASRepo + "/.github/workflows/source-lock-proposal.yml@refs/heads/main", "GH_TOKEN": "fixture"}
	get := func(key string) string { return env[key] }
	if err := requireReleaseCASWriter(get); err != nil {
		t.Fatal(err)
	}
	for key, value := range env {
		delete(env, key)
		if err := requireReleaseCASWriter(get); err == nil {
			t.Fatalf("admitted without %s", key)
		}
		env[key] = value
	}
	t.Setenv("GITHUB_EVENT_NAME", "pull_request")
	if _, err := releaseCASGH("api", "unused"); err == nil || !strings.Contains(err.Error(), "trusted main") {
		t.Fatalf("unguarded invocation: %v", err)
	}
}

func TestSourceProposalSeedGuard(t *testing.T) {
	env := map[string]string{
		"GITHUB_ACTIONS":      "true",
		"GITHUB_REPOSITORY":   releaseCASRepo,
		"GITHUB_REF":          "refs/heads/main",
		"GITHUB_EVENT_NAME":   "schedule",
		"GITHUB_WORKFLOW_REF": releaseCASRepo + "/.github/workflows/source-lock-proposal.yml@refs/heads/main",
		"GH_TOKEN":            "fixture",
	}
	get := func(key string) string { return env[key] }
	const lock = "data/geosite-inputs.lock.json"
	for _, event := range []string{"schedule", "workflow_dispatch"} {
		env["GITHUB_EVENT_NAME"] = event
		if !isSourceProposalSeed(get, lock, "") {
			t.Fatalf("source proposal rejected for %s", event)
		}
		if err := requireReleaseCASWriter(get); (event == "workflow_dispatch") != (err == nil) {
			t.Fatalf("source proposal writer guard mismatch for %s: %v", event, err)
		}
	}
	for key, value := range env {
		env[key] = ""
		if isSourceProposalSeed(get, lock, "") {
			t.Fatalf("source proposal admitted without %s", key)
		}
		env[key] = value
	}
	if !isSourceProposalSeed(get, lock, strings.Repeat("a", 40)) || isSourceProposalSeed(get, "other-lock.json", "") {
		t.Fatal("source proposal did not admit an exact candidate lock seed")
	}
	env["GITHUB_EVENT_NAME"] = "pull_request"
	if isSourceProposalSeed(get, lock, "") {
		t.Fatal("source proposal admitted a pull request event")
	}
}

func TestReleaseSeedLock(t *testing.T) {
	reviewed, err := os.ReadFile("../../data/geosite-inputs.lock.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(map[string]any, []any, map[string]any)
		want string
	}{
		{"unchanged", nil, ""},
		{"reordered", func(_ map[string]any, rows []any, _ map[string]any) { rows[0], rows[1] = rows[1], rows[0] }, ""},
		{"new-pin", func(_ map[string]any, _ []any, row map[string]any) {
			rev := strings.Repeat("a", 40)
			row["url"] = strings.ReplaceAll(LockString(row, "url"), LockString(row, "revision"), rev)
			row["revision"] = rev
		}, ""},
		{"name", func(_ map[string]any, _ []any, row map[string]any) { row["name"] = "other" }, "candidate source registry changed"},
		{"output", func(_ map[string]any, _ []any, row map[string]any) { row["output"] = "other.dat" }, "candidate source registry changed"},
		{"repository", func(_ map[string]any, _ []any, row map[string]any) {
			row["url"] = strings.ReplaceAll(LockString(row, "url"), LockString(row, "repository"), "other/repo")
			row["repository"] = "other/repo"
		}, "candidate source registry changed"},
		{"transport-kind", func(_ map[string]any, _ []any, row map[string]any) {
			row["asset"] = map[string]any{"id": 1, "size": row["size"], "digest": "sha256:" + LockString(row, "sha256"), "tag": "v1"}
			row["url"] = "https://github.com/" + LockString(row, "repository") + "/releases/download/v1/geosite.dat"
		}, "candidate source registry changed"},
		{"missing-source", func(l map[string]any, rows []any, _ map[string]any) { l["sources"] = rows[1:] }, "candidate source registry changed"},
		{"extra-field", func(l map[string]any, _ []any, _ map[string]any) { l["unexpected"] = "x" }, "unexpected lock fields"},
		{"invalid-pin", func(_ map[string]any, _ []any, row map[string]any) { row["revision"] = "main" }, "invalid repository or revision"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lock, err := StoreJSON(reviewed)
			if err != nil {
				t.Fatal(err)
			}
			rows := lock["sources"].([]any)
			if tc.edit != nil {
				tc.edit(lock, rows, rows[0].(map[string]any))
			}
			raw, err := json.MarshalIndent(lock, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			raw = append(raw, '\r', '\n')
			calls := 0
			got, err := releaseSeedLock(reviewed, strings.Repeat("b", 40), func(...string) ([]byte, error) { calls++; return raw, nil })
			if calls != 1 {
				t.Fatalf("calls=%d", calls)
			}
			if tc.want == "" {
				if err != nil || !bytes.Equal(got, raw) {
					t.Fatalf("exact bytes not returned: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) || got != nil {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
	noFetch := func(...string) ([]byte, error) { t.Fatal("unexpected fetch"); return nil, nil }
	if got, err := releaseSeedLock(reviewed, "", noFetch); err != nil || !bytes.Equal(got, reviewed) {
		t.Fatalf("main lock: %v", err)
	}
	if _, err := releaseSeedLock(reviewed, "main", noFetch); err == nil {
		t.Fatal("accepted mutable ref")
	}
	if _, err := releaseSeedLock([]byte("invalid"), strings.Repeat("b", 40), noFetch); err == nil {
		t.Fatal("accepted invalid main lock")
	}
}
