package formats

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSRSTypedRoundTrip(t *testing.T) {
	r := rules{Full: map[string]bool{"api.xn--bcher-kva.example": true}, Roots: map[string]bool{"xn--e1afmkfd.example": true, "example.net": true}}
	valid := `{"version":1,"rules":[{"domain":"api.xn--bcher-kva.example","domain_suffix":["xn--e1afmkfd.example","example.net"]}]}`
	got, err := srsRoundTrip("RU", r, []byte(valid))
	if err != nil || !matchesFormatAssertion("a.xn--e1afmkfd.example", got) || matchesFormatAssertion("a.api.xn--bcher-kva.example", got) {
		t.Fatalf("typed match changed: %v", err)
	}
	for _, bad := range []string{
		strings.Replace(valid, `"version":1`, `"version":2`, 1),
		strings.Replace(valid, `"domain":`, `"domain_keyword":`, 1),
		strings.Replace(valid, `"example.net"`, `"xn--e1afmkfd.example"`, 1),
		strings.Replace(valid, `"example.net"`, `"extra.net"`, 1),
		strings.Replace(valid, `,"example.net"`, ``, 1),
		strings.Replace(valid, `"api.xn--bcher-kva.example"`, `null`, 1),
		strings.Replace(valid, `"domain":`, `"invert":true,"domain":`, 1),
		valid + `null`,
	} {
		if _, err := srsRoundTrip("RU", r, []byte(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

func TestFormatParallelIsolation(t *testing.T) {
	cats := map[string]rules{"BLOCK": {}, "OTHER": {}, "RU": {}}
	out := t.TempDir()
	ready := make(chan struct{}, 2)
	compile := func(_, dir, category string, _ rules) error {
		if filepath.Base(filepath.Dir(dir)) == "primary" && category != "RU" {
			ready <- struct{}{}
			deadline := time.Now().Add(5 * time.Second)
			for len(ready) < 2 {
				if time.Now().After(deadline) {
					return fmt.Errorf("workers were not concurrent")
				}
				time.Sleep(time.Millisecond)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "source"), []byte(category), 0600); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, srsName(category)), []byte(category), 0600)
	}
	if err := buildFormat(cats, "fixture", out, 2, true, ".srs", srsChecksum, compile); err != nil {
		t.Fatal(err)
	}
	for category := range cats {
		data, err := os.ReadFile(filepath.Join(out, srsName(category)))
		if err != nil || string(data) != category {
			t.Fatalf("isolated output %s: %q %v", category, data, err)
		}
	}
}
