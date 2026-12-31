package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestReadLogicalStateBytesPrettyV3(t *testing.T) {
	logical := map[string]any{
		"schema_version": json.Number("2"),
		"domains":        map[string]any{},
		"core_snapshot": map[string]any{
			"tag":        "latest-geoip-client-v41",
			"release_id": json.Number("443012073"),
		},
	}
	env, err := stateCodecEncode(logical)
	if err != nil {
		t.Fatalf("stateCodecEncode: %v", err)
	}
	pretty, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		t.Fatalf("MarshalIndent: %v", err)
	}
	pretty = append(pretty, '\n')

	got, err := readLogicalStateBytes(pretty)
	if err != nil {
		t.Fatalf("readLogicalStateBytes(pretty v3): %v", err)
	}
	wantCanon, err := stateCodecCanonical(logical)
	if err != nil {
		t.Fatalf("canonical logical: %v", err)
	}
	gotCanon, err := stateCodecCanonical(got)
	if err != nil {
		t.Fatalf("canonical decoded: %v", err)
	}
	if string(gotCanon) != string(wantCanon) {
		t.Fatalf("decoded logical state mismatch:\n got: %s\nwant: %s", gotCanon, wantCanon)
	}
	for _, raw := range []string{
		`{"schema_version":4,"domains":{}}`,
		`{"schema_version":2,"domains":{"example.ru":{}}}`,
	} {
		if _, err := readLogicalStateBytes([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid state %s", raw)
		}
	}
	env["logical_sha256"] = strings.Repeat("0", 64)
	badDigest, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readLogicalStateBytes(badDigest); err == nil {
		t.Fatal("accepted invalid logical digest")
	}
	logical["domains"] = map[string]any{"example.ru": map[string]any{}}
	invalid, err := stateCodecEncode(logical)
	if err != nil {
		t.Fatal(err)
	}
	badSchema, err := json.MarshalIndent(invalid, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readLogicalStateBytes(badSchema); err == nil {
		t.Fatal("accepted invalid decoded state")
	}
}
