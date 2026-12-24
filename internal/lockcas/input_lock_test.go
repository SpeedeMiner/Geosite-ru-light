package lockcas

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestInputLock(t *testing.T) {
	raw, err := os.ReadFile("../../data/geosite-inputs.lock.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateInputLock(strings.NewReader(string(raw))); err != nil {
		t.Fatal(err)
	}
	revision, digest := strings.Repeat("a", 40), strings.Repeat("b", 64)
	fixture, err := json.Marshal(map[string]any{
		"schema":                1,
		"domain_list_community": map[string]any{"repository": "v2fly/domain-list-community", "revision": revision, "archive_tree_sha256": digest},
		"sources": []any{
			map[string]any{"name": "raw", "output": "raw.dat", "repository": "Owner/Raw", "revision": revision, "asset": nil, "url": "https://raw.githubusercontent.com/Owner/Raw/" + revision + "/geosite.dat", "size": 42, "sha256": digest},
			map[string]any{"name": "release", "output": "release.dat", "repository": "Owner/Release", "revision": revision, "asset": map[string]any{"id": 123, "size": 42, "digest": "sha256:" + digest, "tag": "v1"}, "url": "https://github.com/Owner/Release/releases/download/v1/geosite.dat", "size": 42, "sha256": digest},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		edit func(map[string]any, []any, map[string]any, map[string]any, map[string]any)
		want string
	}{
		{"valid raw and release", nil, ""},
		{"legacy tree", func(l map[string]any, _ []any, tree, _, _ map[string]any) { delete(tree, "archive_tree_sha256") }, ""},
		{"schema", func(l map[string]any, _ []any, _, _, _ map[string]any) { l["schema"] = 2 }, "unsupported"},
		{"empty", func(l map[string]any, _ []any, _, _, _ map[string]any) { l["sources"] = []any{} }, "empty"},
		{"wrong tree repo", func(_ map[string]any, _ []any, tree, _, _ map[string]any) { tree["repository"] = "other/repo" }, "v2fly revision"},
		{"wrong tree revision", func(_ map[string]any, _ []any, tree, _, _ map[string]any) { tree["revision"] = "main" }, "v2fly revision"},
		{"wrong tree hash", func(_ map[string]any, _ []any, tree, _, _ map[string]any) { tree["archive_tree_sha256"] = "bad" }, "fingerprint"},
		{"duplicate source", func(_ map[string]any, rows []any, _, raw, release map[string]any) { release["name"] = raw["name"] }, "duplicate source"},
		{"duplicate output", func(_ map[string]any, rows []any, _, raw, release map[string]any) { release["output"] = raw["output"] }, "duplicate output"},
		{"unsafe output", func(_ map[string]any, _ []any, _, raw, _ map[string]any) { raw["output"] = "../unsafe.dat" }, "output"},
		{"zero size", func(_ map[string]any, _ []any, _, raw, _ map[string]any) { raw["size"] = 0 }, "size"},
		{"oversize", func(_ map[string]any, _ []any, _, raw, _ map[string]any) { raw["size"] = liveMaxBytes + 1 }, "size"},
		{"fractional size", func(_ map[string]any, _ []any, _, raw, _ map[string]any) { raw["size"] = 1.5 }, "size"},
		{"wrong digest", func(_ map[string]any, _ []any, _, raw, _ map[string]any) { raw["sha256"] = "bad" }, "SHA-256"},
		{"mutable raw", func(_ map[string]any, _ []any, _, raw, _ map[string]any) {
			raw["url"] = strings.ReplaceAll(raw["url"].(string), raw["revision"].(string), "main")
		}, "locked commit"},
		{"traversal", func(_ map[string]any, _ []any, _, raw, _ map[string]any) {
			raw["url"] = strings.ReplaceAll(raw["url"].(string), "/geosite.dat", "/../geosite.dat")
		}, "raw path"},
		{"encoded traversal", func(_ map[string]any, _ []any, _, raw, _ map[string]any) {
			raw["url"] = strings.ReplaceAll(raw["url"].(string), "/geosite.dat", "/%2e%2e/geosite.dat")
		}, "raw path"},
		{"HTTP", func(_ map[string]any, _ []any, _, raw, _ map[string]any) {
			raw["url"] = strings.ReplaceAll(raw["url"].(string), "https:", "http:")
		}, "input URL"},
		{"query", func(_ map[string]any, _ []any, _, raw, _ map[string]any) { raw["url"] = raw["url"].(string) + "?x=1" }, "input URL"},
		{"missing asset", func(_ map[string]any, _ []any, _, raw, _ map[string]any) { delete(raw, "asset") }, "asset metadata"},
		{"release digest", func(_ map[string]any, _ []any, _, _, release map[string]any) {
			release["asset"].(map[string]any)["digest"] = "sha256:" + strings.Repeat("0", 64)
		}, "release asset metadata"},
		{"release size", func(_ map[string]any, _ []any, _, _, release map[string]any) {
			release["asset"].(map[string]any)["size"] = 1
		}, "release asset metadata"},
		{"release id", func(_ map[string]any, _ []any, _, _, release map[string]any) {
			release["asset"].(map[string]any)["id"] = 0
		}, "release asset metadata"},
		{"release latest", func(_ map[string]any, _ []any, _, _, release map[string]any) {
			release["url"] = strings.ReplaceAll(release["url"].(string), "/download/", "/latest/download/")
		}, "numbered release asset URL"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var lock map[string]any
			decoder := json.NewDecoder(strings.NewReader(string(fixture)))
			decoder.UseNumber()
			if err := decoder.Decode(&lock); err != nil {
				t.Fatal(err)
			}
			rows := lock["sources"].([]any)
			if tt.edit != nil {
				tt.edit(lock, rows, lock["domain_list_community"].(map[string]any), rows[0].(map[string]any), rows[1].(map[string]any))
			}
			data, err := json.Marshal(lock)
			if err != nil {
				t.Fatal(err)
			}
			err = ValidateInputLock(strings.NewReader(string(data)))
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("wanted %q, got %v", tt.want, err)
			}
		})
	}
	for _, data := range []string{"null", "[]", "{}", string(raw) + "{}"} {
		if err := ValidateInputLock(strings.NewReader(data)); err == nil {
			t.Fatalf("accepted invalid JSON: %q", data)
		}
	}
}
