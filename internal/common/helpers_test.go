package common

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestSHA256(t *testing.T) {
	const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got := SHA256Hex([]byte("abc")); got != want {
		t.Fatalf("hash = %s", got)
	}
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := SHA256File(path); err != nil || got != want {
		t.Fatalf("file hash = %s, %v", got, err)
	}
	if _, err := SHA256File(path + ".missing"); err == nil {
		t.Fatal("expected missing file error")
	}
	if got := SHA256CanonicalJSON(map[string]int{"a": 1}); got != SHA256Hex([]byte(`{"a":1}`)) {
		t.Fatalf("canonical hash = %s", got)
	}
	if got := SHA256CanonicalJSON(make(chan int)); got != "" {
		t.Fatalf("invalid JSON hash = %s", got)
	}
}

func TestHostHelpers(t *testing.T) {
	if got := NormalizeHostBase("  Example.COM... "); got != "example.com" {
		t.Fatalf("normalized = %q", got)
	}
	for _, host := range []string{"example.com", "a-b.example", "a.b"} {
		if !IsValidHostname(host) {
			t.Errorf("rejected %q", host)
		}
	}
	for _, host := range []string{"", "localhost", "-a.com", "a-.com", "Example.com", "a..com", "a.com."} {
		if IsValidHostname(host) {
			t.Errorf("accepted %q", host)
		}
	}
}

func TestConfirmedDNSNotFound(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{context.Canceled, false},
		{context.DeadlineExceeded, false},
		{errors.New("other"), false},
		{&net.DNSError{IsNotFound: true}, true},
		{&net.DNSError{IsNotFound: true, IsTimeout: true}, false},
		{&net.DNSError{IsNotFound: true, IsTemporary: true}, false},
	} {
		if got := IsConfirmedDNSNotFound(tc.err); got != tc.want {
			t.Errorf("%v: got %v", tc.err, got)
		}
	}
}
