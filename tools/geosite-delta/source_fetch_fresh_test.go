package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestRequireFreshSources(t *testing.T) {
	sources, err := configuredSources(func(key string) (string, bool) { return key, true })
	if err != nil {
		t.Fatal(err)
	}
	header := "source\ttier\tstatus\tsha256\tfetched_at_unix\n"
	var rows []string
	for _, source := range sources {
		rows = append(rows, fmt.Sprintf("%s\t%d\tfresh\t%s\t123\n", source.Name, source.Tier, strings.Repeat("a", 64)))
	}
	valid := header + strings.Join(rows, "")
	for _, tc := range []struct {
		name, report string
		ok           bool
	}{
		{"fresh", valid, true},
		{"CRLF", strings.ReplaceAll(valid, "\n", "\r\n"), true},
		{"reordered", header + rows[8] + strings.Join(rows[:8], ""), true},
		{"fallback", strings.Replace(valid, "\tfresh\t", "\tfallback\t", 1), false},
		{"failed", strings.Replace(valid, "\tfresh\t", "\tfailed\t", 1), false},
		{"wrong tier", strings.Replace(valid, "\t1\tfresh", "\t2\tfresh", 1), false},
		{"unknown", strings.Replace(valid, sources[0].Name, "unknown", 1), false},
		{"duplicate", header + rows[1] + strings.Join(rows[1:], ""), false},
		{"missing", header + strings.Join(rows[:8], ""), false},
		{"extra", valid + rows[0], false},
		{"missing status", strings.Replace(valid, "status", "other", 1), false},
		{"duplicate header", strings.Replace(valid, "sha256", "source", 1), false},
		{"truncated row", valid + "hydra\t1\n", false},
		{"empty", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := requireFreshSources(strings.NewReader(tc.report), sources); (err == nil) != tc.ok {
				t.Fatalf("ok=%t, error=%v", tc.ok, err)
			}
		})
	}
	if err := requireFreshSources(strings.NewReader(valid), sources[:8]); err == nil {
		t.Fatal("accepted incomplete configured inventory")
	}
}
