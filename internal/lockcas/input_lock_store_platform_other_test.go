//go:build !linux

package lockcas

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProtectedStoreFailsClosedWithoutLinux(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store")
	if err := initReviewedStore(path); err == nil {
		t.Fatal("protected store must require Linux")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("unsupported store must not be created: %v", err)
	}
}
