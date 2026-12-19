package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAttributionPlaceholders(t *testing.T) {
	dir := t.TempDir()
	if err := attributionPlaceholders(dir); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"research-only-placeholder.dat": "",
		"empty-category-ru.dat":         "\x0a\x0d\x0a\x0bcategory-ru",
		"empty-positive.txt":            "domain:attribution-placeholder.ru\n",
	} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(raw) != want {
			t.Fatalf("%s: %q, %v", name, raw, err)
		}
	}
}

func TestAttributionStage(t *testing.T) {
	dir := t.TempDir()
	write := func(name, value string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	manifest := write("source", "hydra|private\r\n\rhydra|category-ru\u2028hydra-extra|keep\ndigne|category-ru")
	local := write("local-source", "full:example.org\r\n")
	v2fly := write("v2fly-source", "domain:example.net")
	all := "hydra|private\n\nhydra|category-ru\nhydra-extra|keep\ndigne|category-ru\n"
	for _, tc := range []struct{ omit, selected, merged string }{
		{"", all, "full:example.org\r\n\ndomain:example.net"},
		{"hydra", "\nhydra-extra|keep\ndigne|category-ru\n", "full:example.org\r\n\ndomain:example.net"},
		{"digne", "hydra|private\n\nhydra|category-ru\nhydra-extra|keep\n", "full:example.org\r\n\ndomain:example.net"},
		{"runetfreedom", all, "full:example.org\r\n\ndomain:example.net"},
		{"local", all, "\ndomain:example.net"},
		{"v2fly", all, "full:example.org\r\n\n"},
	} {
		t.Run(tc.omit, func(t *testing.T) {
			out := t.TempDir()
			if err := attributionStage(out, tc.omit, manifest, local, v2fly); err != nil {
				t.Fatal(err)
			}
			for name, want := range map[string]string{"manifest.txt": tc.selected, "local.txt": tc.merged} {
				raw, err := os.ReadFile(filepath.Join(out, name))
				if err != nil || string(raw) != want {
					t.Fatalf("%s: %q != %q, %v", name, raw, want, err)
				}
			}
		})
	}
	for _, tc := range []struct{ omit, manifest, local string }{
		{"invalid", manifest, local},
		{"", write("bad-utf8", "\xff"), local},
		{"", manifest, filepath.Join(dir, "missing")},
	} {
		out := t.TempDir()
		if err := attributionStage(out, tc.omit, tc.manifest, tc.local, v2fly); err == nil {
			t.Fatal("accepted invalid input")
		}
		if _, err := os.Stat(filepath.Join(out, "manifest.txt")); !os.IsNotExist(err) {
			t.Fatal("published manifest on invalid input")
		}
	}
}
