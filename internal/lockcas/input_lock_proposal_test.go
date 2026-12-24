package lockcas

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func proposalFixture(t *testing.T) ([]byte, proposalLock) {
	t.Helper()
	raw, err := os.ReadFile("../../data/geosite-inputs.lock.json")
	if err != nil {
		t.Fatal(err)
	}
	lock, err := readProposalLock(raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, lock
}
func proposalRow(t *testing.T, lock proposalLock, name string) proposalSource {
	t.Helper()
	for _, row := range lock.Sources {
		if row.Name == name {
			return row
		}
	}
	t.Fatalf("missing %s", name)
	return proposalSource{}
}

const proposalFixtureData = "fixture source bytes\n"

var proposalRevision = strings.Repeat("b", 40)

func proposalFixtureRelease(row proposalSource, id string) map[string]any {
	tag := "v-fixture"
	filename := filepath.Base(row.URL)
	return map[string]any{"tag_name": tag, "draft": false, "prerelease": false, "assets": []any{map[string]any{"name": filename, "id": json.Number(id), "size": json.Number(fmt.Sprint(len(proposalFixtureData))), "digest": "sha256:" + fingerprintSHA([]byte(proposalFixtureData)), "state": "uploaded", "browser_download_url": "https://github.com/" + row.Repository + "/releases/download/" + tag + "/" + filename}}}
}
func TestLockProposalCanonicalLockAndRetiredSource(t *testing.T) {
	_, lock := proposalFixture(t)
	encoded, err := proposalJSON(lock)
	if err != nil {
		t.Fatal(err)
	}
	checked, err := readProposalLock(encoded)
	if err != nil || !reflect.DeepEqual(lock, checked) {
		t.Fatalf("canonical lock identity changed: %v", err)
	}
	encodedAgain, err := proposalJSON(checked)
	if err != nil || !bytes.Equal(encoded, encodedAgain) {
		t.Fatalf("canonical encoding is not deterministic: %v", err)
	}
	lock.Sources = append(lock.Sources, proposalSource{Name: "vpnyasha", Output: "vpnyasha-geosite.dat"})
	_, err = proposeLock(lock, "unused", "unused", proposalRevision, func(string, string) (string, error) { t.Fatal("checkout contacted"); return "", nil }, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "registry differs") {
		t.Fatalf("retired source admitted: %v", err)
	}
}
func TestLockProposalRawAndChecksum(t *testing.T) {
	_, lock := proposalFixture(t)
	dir := t.TempDir()
	for _, name := range []string{"davoyan", "runetfreedom"} {
		t.Run(name, func(t *testing.T) {
			old := proposalRow(t, lock, name)
			var urls, endpoints []string
			request := func(endpoint string) (map[string]any, error) {
				endpoints = append(endpoints, endpoint)
				return map[string]any{"sha": proposalRevision}, nil
			}
			fetch := func(address, path string, limit int64) error {
				urls = append(urls, address)
				data := proposalFixtureData
				if strings.HasSuffix(address, ".sha256sum") {
					data = fingerprintSHA([]byte(data)) + "  geosite.dat\n"
				}
				return os.WriteFile(path, []byte(data), 0600)
			}
			newRow, err := proposeSource(old, dir, request, fetch)
			if err != nil {
				t.Fatal(err)
			}
			wantURL := strings.Replace(old.URL, old.Revision, proposalRevision, 1)
			if newRow.URL != wantURL || newRow.Revision != proposalRevision || newRow.SHA != fingerprintSHA([]byte(proposalFixtureData)) || newRow.Size != int64(len(proposalFixtureData)) || !reflect.DeepEqual(endpoints, []string{"repos/" + old.Repository + "/commits/" + proposalRawRefs[name]}) {
				t.Fatalf("wrong pin: %+v %v", newRow, endpoints)
			}
			wantURLs := []string{wantURL}
			if name == "runetfreedom" {
				wantURLs = append(wantURLs, wantURL+".sha256sum")
			}
			if !reflect.DeepEqual(urls, wantURLs) {
				t.Fatal(urls)
			}
			if name == "runetfreedom" {
				_, err = proposeSource(old, dir, request, func(address, path string, limit int64) error { return os.WriteFile(path, []byte("bad"), 0600) })
				if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
					t.Fatalf("bad checksum accepted: %v", err)
				}
			}
		})
	}
}
func TestLockProposalReleaseChecks(t *testing.T) {
	_, lock := proposalFixture(t)
	old := proposalRow(t, lock, "hydra")
	dir := t.TempDir()
	for _, mode := range []string{"ok", "bytes", "moving", "missing_digest", "duplicate", "draft", "wrong_url", "not_uploaded"} {
		t.Run(mode, func(t *testing.T) {
			calls, downloads := 0, 0
			request := func(endpoint string) (map[string]any, error) {
				if !strings.HasSuffix(endpoint, "/releases/latest") {
					return map[string]any{"sha": proposalRevision}, nil
				}
				calls++
				obj := proposalFixtureRelease(old, "12345")
				a := obj["assets"].([]any)[0].(map[string]any)
				switch mode {
				case "moving":
					if calls > 1 {
						a["id"] = json.Number("12346")
					}
				case "missing_digest":
					delete(a, "digest")
				case "duplicate":
					obj["assets"] = []any{a, a}
				case "draft":
					obj["draft"] = true
				case "wrong_url":
					a["browser_download_url"] = "https://example.org/invalid"
				case "not_uploaded":
					a["state"] = "new"
				}
				return obj, nil
			}
			row, err := proposeSource(old, dir, request, func(address, path string, limit int64) error {
				downloads++
				data := proposalFixtureData
				if mode == "bytes" {
					data = strings.Repeat("X", len(data))
				}
				return os.WriteFile(path, []byte(data), 0600)
			})
			switch mode {
			case "ok":
				if err != nil || row.Asset.ID != 12345 || row.SHA != fingerprintSHA([]byte(proposalFixtureData)) || calls != 2 || downloads != 1 {
					t.Fatalf("bad release: %+v %v calls=%d downloads=%d", row, err, calls, downloads)
				}
			case "bytes", "moving":
				if err == nil || downloads != 1 {
					t.Fatalf("bad release accepted: %v", err)
				}
			default:
				if err == nil || downloads != 0 {
					t.Fatalf("unverified release downloaded: %v", err)
				}
			}
		})
	}
}
func TestLockProposalFullInventoryAndReport(t *testing.T) {
	raw, old := proposalFixture(t)
	var active, peak atomic.Int32
	request := func(endpoint string) (map[string]any, error) {
		for _, row := range old.Sources {
			if endpoint == "repos/"+row.Repository+"/releases/latest" {
				return proposalFixtureRelease(row, "12345"), nil
			}
		}
		return map[string]any{"sha": proposalRevision}, nil
	}
	fetch := func(address, path string, limit int64) error {
		n := active.Add(1)
		defer active.Add(-1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		data := proposalFixtureData
		if strings.HasSuffix(address, ".sha256sum") {
			data = fingerprintSHA([]byte(data)) + "  geosite.dat\n"
		}
		return os.WriteFile(path, []byte(data), 0600)
	}
	for _, changed := range []bool{false, true} {
		t.Run(fmt.Sprint(changed), func(t *testing.T) {
			checks := 0
			checkout := func(tree, revision string) (string, error) {
				checks++
				if changed && checks == 2 {
					return strings.Repeat("c", 64), nil
				}
				return strings.Repeat("a", 64), nil
			}
			newLock, err := proposeLock(old, t.TempDir(), "fixture", proposalRevision, checkout, request, fetch)
			if changed {
				if err == nil || !strings.Contains(err.Error(), "changed during observation") {
					t.Fatalf("moving tree accepted: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			candidate, err := proposalJSON(newLock)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := readProposalLock(candidate)
			if err != nil || !reflect.DeepEqual(parsed, newLock) {
				t.Fatalf("invalid candidate: %v", err)
			}
			if len(newLock.Sources) != 9 || peak.Load() > 3 || checks != 2 {
				t.Fatalf("unexpected inventory/workers %d/%d", len(newLock.Sources), peak.Load())
			}
			fullReport, err := proposalReport(old, newLock, fingerprintSHA(raw), fingerprintSHA(candidate), time.Unix(0, 0), false)
			if err != nil {
				t.Fatal(err)
			}
			fullReportRaw, err := proposalJSON(fullReport)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("candidate SHA-256 %s; report SHA-256 %s", fingerprintSHA(candidate), fingerprintSHA(fullReportRaw))
			var summary bytes.Buffer
			if err := proposalSummary(&summary, fullReport); err != nil || !strings.Contains(summary.String(), "| runetfreedom | True | True |") || !strings.Contains(summary.String(), "not a rolling release gate") {
				t.Fatalf("bad summary: %v %s", err, summary.String())
			}
			// Metadata-only changes must not be mistaken for byte changes or authorization.
			sameBytes := old
			sameBytes.Sources = append([]proposalSource(nil), old.Sources...)
			sameBytes.Sources[0].Revision = proposalRevision
			report, err := proposalReport(old, sameBytes, fingerprintSHA(raw), fingerprintSHA(candidate), time.Unix(0, 0), false)
			if err != nil {
				t.Fatal(err)
			}
			first := report["sources"].([]map[string]any)[0]
			if first["changed"] != true || first["bytes_changed"] != false || report["authorization"] != false || report["semantic_gate_verified"] != false || report["offline_recovery_verified"] != false || report["durable_snapshot_verified"] != false || report["baseline_change_requires_review"] != true || report["rolling_publication_gate_effect"] != "none" {
				t.Fatal(report)
			}
		})
	}
}

func TestLockProposalDurableReadback(t *testing.T) {
	_, lock := proposalFixture(t)
	root := t.TempDir()
	store := filepath.Join(root, "store")
	snapshot := filepath.Join(root, "snapshot")
	tree := filepath.Join(snapshot, "domain-list-community")
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(tree, "LICENSE"), []byte("fixture license"))
	write(filepath.Join(tree, "data", "example"), []byte("example.test\n"))
	sha, err := FingerprintDataTree(tree)
	if err != nil {
		t.Fatal(err)
	}
	lock.Tree.SHA = sha
	for i := range lock.Sources {
		row := &lock.Sources[i]
		data := []byte(row.Name + "\n")
		row.Size, row.SHA = int64(len(data)), fingerprintSHA(data)
		if row.Asset != nil {
			row.Asset.Size, row.Asset.Digest = row.Size, "sha256:"+row.SHA
		}
		write(filepath.Join(snapshot, "inputs", row.Output), data)
	}
	candidate, err := proposalJSON(lock)
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(snapshot, "geosite-inputs.lock.json"), candidate)
	for _, path := range []string{"", store} {
		verified, err := proposalDurableReadback(path, false, filepath.Join(root, "readback"), candidate)
		if verified || err != nil {
			t.Fatalf("missing store: %v %v", verified, err)
		}
	}
	if err := initReviewedStore(store); err != nil {
		t.Fatal(err)
	}
	verified, err := proposalDurableReadback(store, false, filepath.Join(root, "readback"), candidate)
	if verified || err != nil {
		t.Fatalf("missing manifest: %v %v", verified, err)
	}
	if err := ingestReviewedStore(snapshot, store, candidate); err != nil {
		t.Fatal(err)
	}
	verified, err = proposalDurableReadback(store, false, filepath.Join(root, "readback"), candidate)
	if !verified || err != nil {
		t.Fatalf("valid readback: %v %v", verified, err)
	}
	write(filepath.Join(store, "manifests", fingerprintSHA(candidate)+".json"), []byte("{}"))
	verified, err = proposalDurableReadback(store, false, filepath.Join(root, "bad-readback"), candidate)
	if verified || err == nil {
		t.Fatalf("corrupt manifest treated as miss: %v %v", verified, err)
	}
	if _, err := os.Lstat(filepath.Join(root, "bad-readback")); !os.IsNotExist(err) {
		t.Fatal("corrupt readback escaped staging")
	}
}
