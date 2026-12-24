package main

import (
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
