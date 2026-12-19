package main

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestPairedBenchmarkSummary(t *testing.T) {
	values := []float64{10, 9, 8, 7, 6, 5, 4, 3, 2, 1}
	want := map[string]float64{"n": 10, "p50": 5.5, "p95": 10, "min": 1, "max": 10}
	got, err := benchmarkSummary(values)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []float64{0, math.NaN(), math.Inf(1)} {
		v := append([]float64(nil), values...)
		v[9] = bad
		if _, err := benchmarkSummary(v); err == nil {
			t.Fatal("bad sample admitted")
		}
	}
	if _, err := benchmarkSummary(values[:9]); err == nil {
		t.Fatal("short sample admitted")
	}
	expected := map[string]string{"dat": "abc"}
	if err := benchmarkEqual(expected, expected); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []map[string]string{{}, {"dat": "def"}, {"dat": "abc", "extra": "def"}} {
		if err := benchmarkEqual(expected, bad); err == nil {
			t.Fatal("mismatch admitted")
		}
	}
}
func TestPairedBenchmarkBaseline(t *testing.T) {
	base, head, other := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	for _, tc := range []struct {
		name, base, object, parents, diff string
		ok                                bool
	}{{"valid", base, base, base + " " + other, "", true}, {"invalid", "main", base, base + " " + other, "", false}, {"object", base, other, base + " " + other, "", false}, {"parent", base, base, other + " " + base, "", false}, {"policy", base, base, base + " " + other, "internal/ruretired/parked.go", false}} {
		t.Run(tc.name, func(t *testing.T) {
			git := func(args ...string) (string, error) {
				switch args[0] {
				case "rev-parse":
					return tc.object, nil
				case "show":
					return tc.parents, nil
				case "diff":
					if !reflect.DeepEqual(args, append([]string{"diff", "--name-only", base, head, "--"}, benchmarkPolicy...)) {
						t.Fatal(args)
					}
					return tc.diff, nil
				default:
					t.Fatal(args)
					return "", nil
				}
			}
			err := benchmarkBaseline(tc.base, head, git)
			if (err == nil) != tc.ok {
				t.Fatalf("%v", err)
			}
		})
	}
}
func TestPairedBenchmarkManifestAndCommands(t *testing.T) {
	root := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range benchmarkOutputs {
		write(name, name)
	}
	for _, format := range []string{"srs", "mrs"} {
		for i := 0; i < 18; i++ {
			name := fmt.Sprintf("%s/geosite_%02d.%s", format, i, format)
			write(name, name)
		}
		write(format+"/geosite_"+format+".sha256sum", "sum")
	}
	pins, err := benchmarkManifest(root)
	if err != nil || len(pins) != 48 {
		t.Fatalf("pins=%d err=%v", len(pins), err)
	}
	write("srs/extra", "x")
	if _, err := benchmarkManifest(root); err == nil {
		t.Fatal("extra output admitted")
	}
	work := benchmarkWork{root: root, filter: "filter", delta: "delta"}
	commands := benchmarkCommands(work, "rolling", "floor", "sing", "mihomo")
	if commands["srs"][0] != "python3" || commands["mrs"][0] != "python3" || commands["attribution"][0] != "python3" {
		t.Fatal(commands)
	}
	for _, name := range []string{"srs.go", "mrs.go"} {
		write("tools/geosite-delta/"+name, "go")
	}
	write("tools/geosite-delta/attribution_cli.go", "attribution audit FILTER")
	commands = benchmarkCommands(work, "rolling", "floor", "sing", "mihomo")
	if !reflect.DeepEqual(commands["srs"], []string{"delta", "srs-build", "--dat", "geosite_RU.dat", "--sing-box", "sing", "--output-dir", "srs"}) || commands["mrs"][1] != "mrs-build" || commands["attribution"][1] != "attribution" {
		t.Fatal(commands)
	}
	if env := benchmarkEnv([]string{"GEOSITE_INPUT_DELTA=/bad", "GEOSITE_CATEGORY_DELTA=/bad", "PATH=/bin"}); !reflect.DeepEqual(env, []string{"PATH=/bin"}) {
		t.Fatal(env)
	}
	t.Setenv("GITHUB_EVENT_NAME", "push")
	if err := pairedBenchmark(root, "base", "rolling", "floor", "sing", "mihomo", filepath.Join(root, "output")); err == nil || !strings.Contains(err.Error(), "PR only") {
		t.Fatalf("guard %v", err)
	}
}
