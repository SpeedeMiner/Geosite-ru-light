package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func codecFixture(t *testing.T) map[string]any {
	t.Helper()
	raw := []byte(`{"domains":{"a.example":{"core_snapshot":{"n":9007199254740993,"u":"\u0410\ud83d\ude00","x":1e-07},"extra":[null,true,1.0,-0.0]},"b.example":{"core_snapshot":{"n":9007199254740993,"u":"\u0410\ud83d\ude00","x":1e-07}}},"schema_version":2}` + "\n")
	state, err := stateCodecParse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func TestStateCodecConfiguredStorage(t *testing.T) {
	for _, tc := range []struct {
		mode    string
		want    int
		invalid bool
	}{
		{"", 3, false},
		{"compact", 3, false},
		{"expanded", 2, false},
		{"invalid", 0, true},
	} {
		t.Run("mode="+tc.mode, func(t *testing.T) {
			t.Setenv("GEOSITE_STATE_STORAGE", tc.mode)
			got, err := stateConfiguredStorage(codecFixture(t))
			if (err != nil) != tc.invalid || got != tc.want {
				t.Fatalf("stateConfiguredStorage() = %d, %v; want %d, invalid=%v", got, err, tc.want, tc.invalid)
			}
		})
	}
}
func TestStateCodecRoundtrip(t *testing.T) {
	state := codecFixture(t)
	raw, _ := stateCodecCanonical(state)
	encoded, err := stateCodecEncode(state)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded["core_snapshots"].(map[string]any)) != 1 {
		t.Fatal("not deduplicated")
	}
	if encoded["logical_sha256"] != fingerprintSHA(raw) {
		t.Fatal("logical digest")
	}
	restored, err := stateCodecDecode(encoded)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := stateCodecCanonical(restored)
	if !bytes.Equal(raw, out) {
		t.Fatalf("roundtrip changed %s", out)
	}
	domains := restored["domains"].(map[string]any)
	domains["a.example"].(map[string]any)["core_snapshot"].(map[string]any)["n"] = json.Number("0")
	if domains["b.example"].(map[string]any)["core_snapshot"].(map[string]any)["n"] != json.Number("9007199254740993") {
		t.Fatal("aliased snapshots")
	}
}

func TestStateCodecFaults(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		change     func(map[string]any)
	}{
		{"digest", "logical state digest", func(e map[string]any) { e["logical_sha256"] = strings.Repeat("0", 64) }},
		{"snapshot", "snapshot digest", func(e map[string]any) {
			for _, s := range e["core_snapshots"].(map[string]any) {
				s.(map[string]any)["n"] = nil
			}
		}},
		{"unused", "unused snapshot", func(e map[string]any) {
			s := map[string]any{"unused": true}
			b, _ := stateCodecCanonical(s)
			e["core_snapshots"].(map[string]any)[fingerprintSHA(b)] = s
		}},
		{"misplaced", "reference outside", func(e map[string]any) {
			for k := range e["core_snapshots"].(map[string]any) {
				e["state"].(map[string]any)["bad"] = map[string]any{stateCodecRef: k}
			}
		}},
		{"unknown", "unknown snapshot", func(e map[string]any) {
			e["state"].(map[string]any)["core_snapshot"] = map[string]any{stateCodecRef: strings.Repeat("0", 64)}
		}},
		{"inline", "noncanonical state envelope", func(e map[string]any) {
			s := codecFixture(t)
			s["core_snapshot"] = map[string]any{"inline": true}
			b, _ := stateCodecCanonical(s)
			e["logical_sha256"] = fingerprintSHA(b)
			e["state"].(map[string]any)["core_snapshot"] = s["core_snapshot"]
		}},
		{"extra", "invalid state envelope", func(e map[string]any) { e["unexpected"] = nil }},
		{"version", "unsupported storage version", func(e map[string]any) { e["schema_version"] = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := stateCodecEncode(codecFixture(t))
			if err != nil {
				t.Fatal(err)
			}
			tc.change(e)
			_, err = stateCodecDecode(e)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
		})
	}
	for _, raw := range []string{"{\"x\":1,\"x\":2}\n", "{}{}\n", "{\"x\":NaN}\n", "{\"x\":\"\\ud800\"}\n"} {
		if _, err := stateCodecParse([]byte(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	for _, key := range []string{stateCodecRef, "core_snapshot"} {
		s := codecFixture(t)
		s["core_snapshot"] = map[string]any{key: map[string]any{}}
		if _, err := stateCodecEncode(s); err == nil {
			t.Fatalf("accepted nested %s", key)
		}
	}
	var deep any = nil
	for i := 0; i < stateCodecDepth+1; i++ {
		deep = []any{deep}
	}
	s := codecFixture(t)
	s["extra"] = deep
	if _, err := stateCodecEncode(s); err == nil || !strings.Contains(err.Error(), "nesting") {
		t.Fatalf("depth: %v", err)
	}
}

func TestStateCodecExpansionLimit(t *testing.T) {
	snapshot := map[string]any{"data": strings.Repeat("a", 1024*1024)}
	b, _ := stateCodecCanonical(snapshot)
	key := fingerprintSHA(b)
	rows := make([]any, 20)
	for i := range rows {
		rows[i] = map[string]any{"core_snapshot": map[string]any{stateCodecRef: key}}
	}
	e := map[string]any{"schema_version": json.Number("3"), "encoding": stateCodecEncoding, "logical_sha256": strings.Repeat("0", 64), "state": map[string]any{"schema_version": json.Number("2"), "domains": map[string]any{}, "rows": rows}, "core_snapshots": map[string]any{key: snapshot}}
	if _, err := stateCodecDecode(e); err == nil || !strings.Contains(err.Error(), "expanded state exceeds size limit") {
		t.Fatalf("expansion: %v", err)
	}
}
