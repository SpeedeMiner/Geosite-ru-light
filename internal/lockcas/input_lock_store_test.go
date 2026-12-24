package lockcas

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreCredentialScreen(t *testing.T) {
	token := "ghp_" + strings.Repeat("a", 30)
	for _, tc := range []struct {
		name, value string
		reject      bool
	}{
		{"ordinary", "ordinary domain data", false},
		{"embedded", "prefix_" + token + "_suffix", false},
		{"github", "(" + token + ")", true},
		{"private key", "-----BEGIN RSA PRIVATE KEY-----", true},
		{"cross chunk", strings.Repeat("x", 1024*1024-7) + "\n" + token + "\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "object")
			if err := os.WriteFile(p, []byte(tc.value), 0600); err != nil {
				t.Fatal(err)
			}
			err := screenStoreObject(p, "fixture")
			if (err != nil) != tc.reject {
				t.Fatalf("screen result: %v", err)
			}
			if tc.reject {
				failure, ok := err.(*snapshotFailure)
				if !ok || failure.Source != "fixture" || failure.Reason != "archive_invalid" || bytes.Contains([]byte(err.Error()), []byte(token)) {
					t.Fatal("invalid diagnostic")
				}
			}
		})
	}
}
