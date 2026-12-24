package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestProbeJSONLMissingOperationCounts(t *testing.T) {
	var counts []string
	for _, key := range telemetryAllFields {
		counts = append(counts, strconv.Quote(key)+":0")
	}
	raw := `{"host":"a.example","operation_counts":{` + strings.Join(counts, ",") + "}}\n" + `{"host":"b.example"}`
	_, got, err := vpnParseProbeResults(raw, []string{"a.example", "b.example"})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range telemetryAllFields {
		if got[key] != metricsNotInstrumented {
			t.Fatalf("%s: %v", key, got)
		}
	}
	for _, key := range telemetryAllFields {
		found := false
		for _, field := range vpnPrescreenFields {
			found = found || field == key
		}
		if !found {
			t.Fatalf("prescreen missing %s", key)
		}
	}
}

func TestMaintenanceExclusionsRegistryReadErrors(t *testing.T) {
	root := t.TempDir()
	if _, err := loadMaintenanceExclusions(root); err != nil {
		t.Fatalf("missing registry: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(root, "data", "retired-domains.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := loadMaintenanceExclusions(root); err == nil {
		t.Fatal("directory registry accepted")
	}
}

func TestFinalizeApkScanState(t *testing.T) {
	for _, tc := range []struct {
		name                          string
		complete, writeFails, advance bool
	}{
		{"interrupted", false, false, false},
		{"write failed", true, true, false},
		{"written", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			state := map[string]int64{"pkg": 1}
			if err := saveApkScanState(path, state); err != nil {
				t.Fatal(err)
			}
			writeErr := errors.New("write failed")
			err := finalizeApkScanState(func() error {
				if tc.writeFails {
					return writeErr
				}
				return os.WriteFile(filepath.Join(filepath.Dir(path), "results.jsonl"), []byte("{}\n"), 0600)
			}, path, state, map[string]int64{"pkg": 2}, tc.complete)
			if (err != nil) != tc.writeFails {
				t.Fatalf("unexpected error: %v", err)
			}
			disk, err := loadApkScanState(path)
			if err != nil {
				t.Fatal(err)
			}
			want := int64(1)
			if tc.advance {
				want = 2
			}
			if disk["pkg"] != want || state["pkg"] != want {
				t.Fatalf("disk=%v memory=%v", disk, state)
			}
		})
	}
}

type zeroFeedReader struct{}

func (zeroFeedReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestBoundedFeedReader(t *testing.T) {
	for _, size := range []int64{discoverFeedMaxBytes, discoverFeedMaxBytes + 1} {
		r := newBoundedFeedReader(io.NopCloser(io.LimitReader(zeroFeedReader{}, size)), discoverFeedMaxBytes)
		_, err := io.Copy(io.Discard, r)
		r.Close()
		if (err != nil) != (size > discoverFeedMaxBytes) {
			t.Fatalf("size=%d err=%v", size, err)
		}
	}
}
