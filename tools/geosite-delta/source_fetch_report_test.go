package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLiveDiscoveryReport(t *testing.T) {
	raw, err := os.ReadFile("../../data/geosite-inputs.lock.json")
	if err != nil {
		t.Fatal(err)
	}
	lock, err := storeJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	pins := map[string]string{}
	for _, value := range lock["sources"].([]any) {
		row := value.(map[string]any)
		pins[lockString(row, "name")] = lockString(row, "sha256")
	}
	sources, err := configuredSources(func(key string) (string, bool) { return key, true })
	if err != nil {
		t.Fatal(err)
	}
	revision := lockString(lock["domain_list_community"].(map[string]any), "revision")
	root := t.TempDir()
	const header = "source\ttier\tstatus\tsha256\tfetched_at_unix\n"
	var rows []string
	for i := range sources {
		s := &sources[i]
		s.Output = filepath.Join(root, s.Name)
		s.URL = "https://example.org/é?x=1&y=2"
		if err := os.WriteFile(s.Output, []byte(s.Name), 0600); err != nil {
			t.Fatal(err)
		}
		status, sha := "fresh", pins[s.Name]
		if i == 2 {
			status, sha = "fallback", strings.Repeat("a", 64)
		}
		rows = append(rows, fmt.Sprintf("%s\t%d\t%s\t%s\t123\n", s.Name, s.Tier, status, sha))
	}
	valid := header + strings.Join(rows, "")
	data, err := liveDiscoveryReportBytes(raw, sources, revision, strings.NewReader(valid))
	if err != nil {
		t.Fatal(err)
	}
	var report liveDiscoveryReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if report.Schema != 1 || report.Mode != "discovery" || report.TreeChanged || len(report.Sources) != 9 || !report.Sources[2].Changed || report.Sources[2].Status != "fallback" || report.Sources[2].Tier != "2" {
		t.Fatalf("unexpected report: %+v", report)
	}
	if report.Sources[0].Changed || report.Sources[0].Size != int64(len(sources[0].Name)) || !strings.Contains(string(data), `\u00e9?x=1&y=2`) || !strings.HasSuffix(string(data), "\n") {
		t.Fatalf("unexpected encoding: %s", data)
	}
	changed, err := liveDiscoveryReportBytes(raw, sources, strings.Repeat("f", 40), strings.NewReader(valid))
	if err != nil || !strings.Contains(string(changed), `"tree_changed": true`) {
		t.Fatalf("changed tree: %s, %v", changed, err)
	}
	for name, input := range map[string]string{
		"header":    strings.Replace(valid, "tier", "other", 1),
		"duplicate": valid + rows[0],
		"missing":   header + strings.Join(rows[1:], ""),
		"extra":     valid + "extra\t2\tfresh\t-\t123\n",
		"truncated": valid + "hydra\t1\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := liveDiscoveryReportBytes(raw, sources, revision, strings.NewReader(input)); err == nil {
				t.Fatal("accepted invalid observation")
			}
		})
	}
	if _, err := liveDiscoveryReportBytes(raw, sources, "invalid", strings.NewReader(valid)); err == nil {
		t.Fatal("accepted invalid revision")
	}
	if _, err := liveDiscoveryReportBytes([]byte(`{"schema":2}`), sources, revision, strings.NewReader(valid)); err == nil {
		t.Fatal("accepted invalid lock")
	}
	if err := os.Remove(sources[0].Output); err != nil {
		t.Fatal(err)
	}
	if _, err := liveDiscoveryReportBytes(raw, sources, revision, strings.NewReader(valid)); err == nil {
		t.Fatal("accepted missing payload")
	}
}
