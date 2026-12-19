package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestAttributionInputs(t *testing.T) {
	root := t.TempDir()
	categories := filepath.Join(root, "local", "categories")
	explicit := filepath.Join(root, "baseline.dat")
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write(explicit, "baseline")
	identity := func(content string) attributionInputIdentity {
		return attributionInputIdentity{Size: int64(len(content)), SHA: fmt.Sprintf("%x", sha256.Sum256([]byte(content)))}
	}
	observe := func() map[string]attributionInputIdentity {
		t.Helper()
		got, err := attributionInputs(categories, []string{explicit, explicit})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	want := map[string]attributionInputIdentity{explicit: identity("baseline")}
	if got := observe(); !reflect.DeepEqual(got, want) {
		t.Fatalf("missing optional categories: got %v, want %v", got, want)
	}
	implicit := filepath.Join(categories, "nested", ".rules")
	write(implicit, "rule")
	want[implicit] = identity("rule")
	before := observe()
	if !reflect.DeepEqual(before, want) {
		t.Fatalf("inventory: got %v, want %v", before, want)
	}
	write(implicit, "RULE")
	if reflect.DeepEqual(observe(), before) {
		t.Fatal("same-size implicit edit not detected")
	}
	write(implicit, "rule")
	if !reflect.DeepEqual(observe(), before) {
		t.Fatal("identical bytes must have identical identity")
	}
	if err := os.Remove(implicit); err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(observe(), before) {
		t.Fatal("implicit removal not detected")
	}
	write(implicit, "rule")
	write(filepath.Join(categories, "extra"), "")
	if reflect.DeepEqual(observe(), before) {
		t.Fatal("implicit addition not detected")
	}
	write(explicit, "BASELINE")
	if observe()[explicit] == before[explicit] {
		t.Fatal("same-size explicit edit not detected")
	}
}

func TestAttributionInputsRejectNonregular(t *testing.T) {
	root := t.TempDir()
	regular := filepath.Join(root, "file")
	if err := os.WriteFile(regular, []byte("rules"), 0644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{root, link, filepath.Join(root, "missing")} {
		if _, err := attributionInputs(filepath.Join(root, "categories"), []string{path}); err == nil {
			t.Fatalf("accepted invalid explicit input %s", path)
		}
	}
	if _, err := attributionInputs(link, nil); err == nil {
		t.Fatal("accepted symlink categories root")
	}
	categories := filepath.Join(root, "categories")
	if err := os.Mkdir(categories, 0755); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{regular, root, filepath.Join(root, "missing")} {
		child := filepath.Join(categories, "symlink")
		if err := os.Symlink(target, child); err != nil {
			t.Fatal(err)
		}
		if _, err := attributionInputs(categories, nil); err == nil {
			t.Fatalf("accepted implicit symlink to %s", target)
		}
		if err := os.Remove(child); err != nil {
			t.Fatal(err)
		}
	}
}
