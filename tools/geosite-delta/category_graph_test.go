package main

import (
	"os"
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
