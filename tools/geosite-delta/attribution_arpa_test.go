package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestArpaInventory(t *testing.T) {
	dir := t.TempDir()
	args := []string{}
	for _, name := range []string{"rolling", "floor", "hydra", "yularzhi", "report"} {
		args = append(args, filepath.Join(dir, name))
	}
	published := func(ru ...[]byte) []byte {
		data := candidateSite("RU", ru...)
		for _, name := range strings.Fields("BLOCK APPLE EPICGAMES ESCAPEFROMTARKOV FACEIT GITHUB GOOGLE-DEEPMIND GOOGLE-PLAY MICROSOFT PINTEREST RIOT STEAM TELEGRAM TWITCH TWITCH-ADS WIN-SPY YOUTUBE") {
			data = append(data, candidateSite(name, typedRule(3, "example.org"))...)
		}
		return data
	}
	rolling := published(typedRule(3, "x.in-addr.arpa"), typedRule(3, "api.vendor.net"), typedRule(2, "ip6.arpa"))
	floor := published(typedRule(2, "in-addr.arpa"), typedRule(3, "ip6.arpa"))
	hydra := candidateSite("PRIVATE", typedRule(2, "IN-ADDR.ARPA"), append(typedRule(2, "IP6.ARPA"), wireBytes(3, []byte{0xff})...), typedRule(1, "x.in-addr.arpa"))
	yularzhi := candidateSite("private", typedRule(3, "X.IN-ADDR.ARPA"), append(typedRule(2, "ip6.arpa"), wireNumber(1, 2)...))
	for i, raw := range [][]byte{rolling, floor, hydra, yularzhi} {
		if err := os.WriteFile(args[i], raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := arpaInventory(args); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(args[4])
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(before, &got); err != nil {
		t.Fatal(err)
	}
	var want map[string]any
	if err := json.Unmarshal([]byte(`{"schema_version":1,"production_authorization":false,"reference_count":96,"observed_count":2,"floor_exact_typed":0,"floor_effective_coverage":1,"rows":[{"rule":"full:x.in-addr.arpa","floor_exact_typed":false,"floor_effective_coverage":true,"source_exact_typed":["yularzhi|private"],"source_same_name":["yularzhi|private"],"source_effective_coverage":["hydra|private","yularzhi|private"]},{"rule":"domain:ip6.arpa","floor_exact_typed":false,"floor_effective_coverage":false,"source_exact_typed":["hydra|private"],"source_same_name":["hydra|private"],"source_effective_coverage":["hydra|private"]}],"note":"Source membership from this build's upstream inputs, not historical attribution of the published bytes. No deletion proposed."}`), &want); err != nil {
		t.Fatal(err)
	}
	want["inputs"] = map[string]any{"rolling": fingerprintSHA(rolling), "floor": fingerprintSHA(floor), "hydra": fingerprintSHA(hydra), "yularzhi": fingerprintSHA(yularzhi)}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected inventory: %s", before)
	}
	for name, raw := range map[string][]byte{
		"missing PRIVATE":   candidateSite("OTHER", typedRule(2, "arpa")),
		"duplicate PRIVATE": append(append([]byte{}, hydra...), hydra...),
		"truncated":         hydra[:len(hydra)-1],
		"unknown rule":      candidateSite("PRIVATE", wireBytes(4, nil)),
		"invalid UTF-8":     candidateSite("PRIVATE", typedRule(2, string([]byte{0xff}))),
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(args[2], raw, 0600); err != nil {
				t.Fatal(err)
			}
			if err := arpaInventory(args); err == nil {
				t.Fatal("invalid upstream accepted")
			}
			after, err := os.ReadFile(args[4])
			if err != nil || string(after) != string(before) {
				t.Fatal("invalid input replaced report")
			}
		})
	}
	if err := os.WriteFile(args[2], hydra, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(args[0], candidateSite("RU", typedRule(2, "arpa")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := arpaInventory(args); err == nil {
		t.Fatal("incomplete published inventory accepted")
	}
}
