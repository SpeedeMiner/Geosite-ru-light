package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDiscoveryDenyNormalizesTrailingDot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deny.txt")
	if err := os.WriteFile(path, []byte("  EXAMPLE.COM.  \r\n# comment\n\nOther.NET\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := discoveryDeny(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"example.com", "other.net"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}
