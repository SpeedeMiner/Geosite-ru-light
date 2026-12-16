package main

import (
	"encoding/json"
	"errors"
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
	env := map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": releaseCASRepo, "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_WORKFLOW_REF": releaseCASRepo + "/.github/workflows/locked-inputs-cas.yml@refs/heads/main", "GH_TOKEN": "fixture"}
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
	if _, err := releaseInventoryGH("api", "unused"); err == nil || !strings.Contains(err.Error(), "trusted main") {
		t.Fatalf("unguarded invocation: %v", err)
	}
}
