package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	retirement "github.com/SpeedeMiner/Geosite-ru-light/data"
)

func TestOptionalRetirementRegistryContract(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "retired-domains.json")
	check := func(wantError bool) {
		t.Helper()
		_, vpnErr := readOptionalRetirementRegistry(path, retirement.Parse)
		_, stateErr := readOptionalRetirementRegistry(path, stateParseRaw)
		if (vpnErr != nil) != wantError || (stateErr != nil) != wantError {
			t.Fatalf("vpn=%v state=%v wantError=%v", vpnErr, stateErr, wantError)
		}
	}
	// Both callers use the same loader in every event mode.
	check(false)
	if err := os.WriteFile(path, []byte("{broken"), 0600); err != nil {
		t.Fatal(err)
	}
	check(true)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	check(true)
}

func TestTrafficCandidateLoaderRejectsInvalidInput(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "data"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "data", "auto-direct-traffic-candidates.tsv")
	for _, raw := range []string{
		"example.net\tshort\n",
		"example.net documented purpose\n",
		"example.net\tdocumented purpose\nexample.net\tsecond purpose\n",
		"example.net\tdocumented \xff purpose\n",
	} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadTrafficCandidateSet(root); err == nil {
			t.Fatalf("accepted invalid traffic %q", raw)
		}
	}
	if err := os.WriteFile(path, []byte("example.net\tdocumented purpose\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := loadTrafficCandidateSet(root)
	if err != nil || !reflect.DeepEqual(got, map[string]bool{"example.net": true}) {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestOperationCountsCompleteForPipelineMetrics(t *testing.T) {
	counters := newCorpOpCounters()
	counters.add("rdap", 3)
	counters.add("cache_hits", 1)
	for _, report := range []map[string]any{newCorpOpCounters().snapshot(), counters.snapshot()} {
		combined := telemetryCombine([]any{report})
		for _, key := range telemetryAllFields {
			if _, ok := report[key]; !ok || combined[key] == metricsNotInstrumented {
				t.Fatalf("missing or uninstrumented %s: %v", key, combined)
			}
		}
	}
	if got := telemetryCombine([]any{counters.snapshot()}); got["rdap"] != int64(3) || got["cache_hits"] != int64(1) {
		t.Fatalf("counts lost: %v", got)
	}
}

func TestAutoPromotionReadsRemoteBeforeState(t *testing.T) {
	var calls []string
	stop := errors.New("stop at fetch")
	tip := strings.Repeat("a", 40)
	git := func(_ []string, _ []byte, _ int, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		if strings.Contains(calls[len(calls)-1], "ls-remote ") {
			return []byte(fmt.Sprintf("%s\t%s\n", tip, journalStateRef)), nil
		}
		return nil, stop
	}
	_, err := autoPromotionReadState(git)
	if err == nil || len(calls) != 2 || !strings.Contains(calls[0], "ls-remote ") || !strings.Contains(calls[1], "fetch ") {
		t.Fatalf("calls=%v err=%v", calls, err)
	}
}
