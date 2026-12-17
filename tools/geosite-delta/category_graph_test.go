package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestCategoryGraph(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"category-ru": " # comment\ninclude:child # note\ninclude: spaced\ninclude:filtered @ru\nINCLUDE:Mixed\ninclude:private\ninclude:bad-ban-zone\ninclude:blocked-ru\ninclude:../escape\nexample.org @ru\n",
		"child":       "include:category-ru\ninclude:missing\nchild.example @RU @ru\nfull:no.example @ru\nregexp:.*\nkeyword:no\nno.example @ads\nno.example @ru @ads\nno.example @!ru\nno.example @cn\nno.example @telemetry\n",
		"spaced":      "domain:spaced.example\nDOMAIN:legacy.example\n",
		"mixed":       "straße.example\r\nsecond.example\u2028third.example\x1c fourth.example # comment\n",
		"filtered":    "never.example\n", "private": "never.example\n", "blocked-ru": "never.example\n",
		"extra-ru": "extra.example\ninclude:child\n",
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := categoryGraph(root, []string{"category-ru", "extra-ru", "category-ru"})
	if err != nil {
		t.Fatal(err)
	}
	want := categoryGraphResult{
		Selected: []string{"category-ru", "child", "extra-ru", "mixed", "spaced"},
		Missing:  []string{"missing"},
		Suffixes: []string{"DOMAIN:legacy.example", "child.example", "example.org", "extra.example", "fourth.example", "second.example", "spaced.example", "straße.example", "third.example"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestCategoryGraphInvalidUTF8(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "category-ru"), []byte("example.\xfforg\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := categoryGraph(root, []string{"category-ru"}); err == nil || !strings.Contains(err.Error(), "failed to read v2fly category") {
		t.Fatalf("expected strict UTF-8 error, got %v", err)
	}
}

func TestCategorySelectionRejectsSelectiveOrInvalidIncludes(t *testing.T) {
	for _, line := range []string{"include:child @ru", "include:child @!ru", "include:../child", "include:", "include:child/other", "İNCLUDE:child"} {
		if got := categorySelectionChild(line); got != "" {
			t.Fatalf("%q unexpectedly selected %q", line, got)
		}
	}
}

func TestCategoryManifest(t *testing.T) {
	root := t.TempDir()
	for name, data := range map[string]string{
		"category-ru":            "include:private\ninclude:blocked-ru\nbase.example\n",
		"category-ip-geo-detect": "geo.example\n",
		"extra-ru":               "extra.example\n",
		"yandex":                 "yandex.example\n",
		"private":                "private.example\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(root, "avito"), 0700); err != nil {
		t.Fatal(err)
	}
	got, err := categoryManifest(root, []string{"extra-ru", "extra-ru"})
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Fields("grimbird|category-ru-whitelist grimbird|ozon grimbird|ru-analytics grimbird|ru-cdn grimbird|ru-finance grimbird|ru-medical grimbird|ru-retail-extra grimbird|ru-transport grimbird|ru-tv grimbird|ru-whitelist-extended grimbird|swift hydra|category-ru hydra|private hydra|whitelist kirill|category-ru mvrvntn|category-ru runetfreedom|category-ip-geo-detect runetfreedom|category-ru runetfreedom|extra-ru runetfreedom|yandex yularzhi|category-ru yularzhi|private")
	if !reflect.DeepEqual(got.Manifest, want) {
		t.Fatalf("manifest: %v", got.Manifest)
	}
	if got.OptionalTotal != 58 || len(got.OptionalMissing) != 57 || len(got.Missing) != 0 || len(got.ExcludedExternal) != 0 {
		t.Fatalf("unexpected inventory: %+v", got)
	}
	if !reflect.DeepEqual(got.HydraAppend, strings.Fields("hydra|apple hydra|epicgames hydra|escapefromtarkov hydra|faceit hydra|github hydra|google-deepmind hydra|google-play hydra|microsoft hydra|pinterest hydra|riot hydra|steam hydra|telegram hydra|twitch hydra|twitch-ads hydra|youtube hydra|win-spy")) {
		t.Fatalf("append: %v", got.HydraAppend)
	}
	got, err = categoryManifest(root, []string{"missing-ru"})
	if err != nil || !reflect.DeepEqual(got.Missing, []string{"missing-ru"}) {
		t.Fatalf("missing: %v %v", got.Missing, err)
	}
}

func TestWriteCategoryManifest(t *testing.T) {
	root := t.TempDir()
	output, hydra, direct := filepath.Join(root, "categories.txt"), filepath.Join(root, "hydra.txt"), filepath.Join(root, "direct.txt")
	graph := categoryManifestResult{
		categoryGraphResult: categoryGraphResult{Suffixes: []string{"z.example", "a.example", "a.example", "xn--e1afmkfd.example", "invalid", "DOMAIN:bad.example", "bad..example", "a.example\n"}},
		Manifest:            []string{"hydra|private", "runetfreedom|category-ru"}, OptionalTotal: 2, OptionalMissing: []string{"missing"}, HydraAppend: []string{"hydra|twitch", "hydra|twitch-ads"}, ExcludedExternal: []string{"external|blocked"},
	}
	var stdout strings.Builder
	if err := writeCategoryManifest(graph, output, hydra, direct, &stdout); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{output: "hydra|private\nrunetfreedom|category-ru\n", hydra: "hydra|twitch\nhydra|twitch-ads\n", direct: "# Generated positive v2fly suffix rules\ndomain:a.example\ndomain:xn--e1afmkfd.example\ndomain:z.example\n"} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("%s: %q %v", path, got, err)
		}
	}
	want := "\nOptional standalone categories present: 1/2\nOptional standalone categories absent in current v2fly data (not fatal):\n  - missing\nDirect v2fly positive RU-tree suffix rules: 3\nExcluded negative external category: external|blocked\n\n========================================\nRU CATEGORY MANIFEST\n========================================\nManifest entries: 2\nManifest written to: " + output + "\nExcluded v2fly categories: 3 fixed names + negative-name patterns\nExcluded negative external categories: 1\n"
	if stdout.String() != want {
		t.Fatalf("stdout: %q", stdout.String())
	}
	for _, path := range []string{output, hydra, direct} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	graph.Missing = []string{"required"}
	stdout.Reset()
	if err := writeCategoryManifest(graph, output, hydra, direct, &stdout); err == nil || stdout.String() != "\nERROR: required v2fly include categories are missing:\n  - required\n" {
		t.Fatalf("missing: %s %v", stdout.String(), err)
	}
	graph.Missing = nil
	graph.Suffixes = []string{"invalid"}
	stdout.Reset()
	if err := writeCategoryManifest(graph, output, hydra, direct, &stdout); err == nil || err.Error() != "empty direct v2fly corporate domain extraction" {
		t.Fatalf("empty: %v", err)
	}
	for _, path := range []string{output, hydra, direct} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("unexpected output %s: %v", path, err)
		}
	}
}

func TestCategoryDynamicRoots(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"extra-ru", "EXTRA-RU", " .hidden-ru", ".hidden-ru", "edge-ru ", "\u001cTrim-RU", "İ-RU", "ΟΣ-RU", "ordinary"} {
		if err := os.WriteFile(filepath.Join(root, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(root, "directory-ru"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"alias-ru": "ordinary", "broken-ru": "missing", "loop-ru": "loop-ru", "dirlink-ru": "directory-ru"} {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := categoryDynamicRoots(root)
	want := []string{"trim-ru", ".hidden-ru", "extra-ru", "alias-ru", "extra-ru", "i\u0307-ru", "ος-ru"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("roots: %q, want %q, err %v", got, want, err)
	}
	if _, err := categoryDynamicRoots(filepath.Join(root, "missing")); err == nil {
		t.Fatal("missing data directory accepted")
	}
}

func TestNormalizeCategorySuffixes(t *testing.T) {
	valid := strings.Repeat("a", 63) + ".example"
	long := strings.Repeat("a", 64) + ".example"
	got, err := normalizeCategorySuffixes([]string{".EXAMPLE.ORG.", valid, long, "bad..example", "a.example\n", "a_b.example", "single", "DOMAIN:bad.example", "..."}, filepath.Join(t.TempDir(), "missing-python"))
	if err != nil || !reflect.DeepEqual(got, []string{"example.org", valid}) {
		t.Fatalf("ASCII normalization: %q, %v", got, err)
	}
	if _, err := normalizeCategorySuffixes([]string{"example.org", "straße.example"}, filepath.Join(t.TempDir(), "missing-python")); err == nil {
		t.Fatal("missing Unicode normalizer accepted")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("legacy Unicode codec unavailable")
	}
	got, err = normalizeCategorySuffixes([]string{"EXAMPLE.ORG", "straße.example", "例え。テスト", "a\u200db.example", "\u0080.example"}, python)
	if err != nil || !reflect.DeepEqual(got, []string{"example.org", "strasse.example", "xn--r8jz45g.xn--zckzah", "ab.example"}) {
		t.Fatalf("Unicode normalization: %q, %v", got, err)
	}
}
