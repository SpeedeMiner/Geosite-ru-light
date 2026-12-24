package lockcas

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLockedMaterialize(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("GEOSITE_INPUT_DIAGNOSTICS", "diagnostics.jsonl")
	payload := []byte("example.org\n")
	row := lockedPayload{Name: "fixture", Output: "example.txt", URL: "https://example.test/pinned", Repository: "Owner/Repo", Revision: strings.Repeat("a", 40), SHA256: fingerprintSHA(payload), Size: int64(len(payload))}
	c := lockedMaterializeConfig{Sources: []lockedPayload{row}, Report: "report.json", ReportJSON: "{\n  \"schema\": 1\n}\n"}
	probe := func(string) int { return 404 }
	download := func(url, dest string, size int64) error {
		if url != row.URL || size != row.Size {
			t.Error("incorrect pinned download")
		}
		return os.WriteFile(dest, payload, 0600)
	}
	if err := lockedMaterialize(c, download, probe); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{row.Output: string(payload), c.Report: c.ReportJSON} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("%s: %q %v", path, got, err)
		}
	}
	if err := os.Mkdir("snapshot", 0700); err != nil {
		t.Fatal(err)
	}
	c.Snapshot = "snapshot"
	c.Method = "durable_storage"
	source := filepath.Join(c.Snapshot, row.Output)
	if err := os.WriteFile(source, payload, 0600); err != nil {
		t.Fatal(err)
	}
	noNetwork := func(string, string, int64) error { t.Error("snapshot contacted network"); return os.ErrInvalid }
	if err := lockedMaterialize(c, noNetwork, probe); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{[]byte("wrong bytes!"), append(append([]byte(nil), payload...), 'x')} {
		if err := os.WriteFile(source, bad, 0600); err != nil {
			t.Fatal(err)
		}
		if err := lockedMaterialize(c, noNetwork, probe); err == nil {
			t.Fatal("bad snapshot accepted")
		}
	}
	if err := os.Remove(source); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../"+row.Output, source); err != nil {
		t.Fatal(err)
	}
	if err := lockedMaterialize(c, noNetwork, probe); err == nil {
		t.Fatal("symlink accepted")
	}
	c.Snapshot = ""
	c.Method = ""
	second := row
	second.Name = "other"
	second.Output = "other.txt"
	second.URL = "https://example.test/missing"
	c.Sources = append(c.Sources, second)
	if err := os.WriteFile(row.Output, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(c.Report); err != nil {
		t.Fatal(err)
	}
	failed := func(url, dest string, size int64) error {
		if url == second.URL {
			return liveTransferError{22, 404}
		}
		return download(url, dest, size)
	}
	if err := lockedMaterialize(c, failed, probe); err == nil {
		t.Fatal("missing pinned input accepted")
	}
	if got, err := os.ReadFile(row.Output); err != nil || string(got) != "old" {
		t.Fatalf("failed stage overwrote prior input: %q %v", got, err)
	}
	for _, path := range []string{second.Output, c.Report} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("unexpected %s", path)
		}
	}
	raw, err := os.ReadFile("diagnostics.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	for _, reason := range []string{"checksum_mismatch", "snapshot_missing", "upstream_unavailable", "verified"} {
		if !strings.Contains(string(raw), `"failure_reason":"`+reason+`"`) {
			t.Fatalf("missing %s", reason)
		}
	}
	c.Sources = append(c.Sources, row)
	if err := lockedMaterialize(c, noNetwork, probe); err == nil {
		t.Fatal("duplicate accepted")
	}
}
