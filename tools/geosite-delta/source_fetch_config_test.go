package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfiguredLiveFetch(t *testing.T) {
	root := t.TempDir()
	local := filepath.Join(root, "local.txt")
	if err := os.WriteFile(local, nil, 0600); err != nil {
		t.Fatal(err)
	}
	lockPath := "../../data/geosite-inputs.lock.json"
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := storeJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := configuredSources(func(key string) (string, bool) { return key, true })
	env := map[string]string{"LOCAL_RU_INPUT_FILE": local, "LOCAL_BLOCK_INPUT_FILE": local, "GEOSITE_SHA_URL": "https://live.invalid/checksum"}
	for _, row := range keys {
		env[row.URL] = "https://live.invalid/" + row.Name
		env[row.Output] = "./out//" + row.Name + ".dat"
	}
	lookup := func(key string) (string, bool) { v, ok := env[key]; return v, ok }
	got, err := configuredLiveFetch(lookup, lockPath)
	if err != nil || len(got.Sources) != 9 || got.RunetSHAURL != env["GEOSITE_SHA_URL"] {
		t.Fatalf("configured fetch: %+v, %v", got, err)
	}
	for i, s := range got.Sources {
		key := keys[i]
		if s.Name != key.Name || s.URL != env[key.URL] || s.Output != "out/"+s.Name+".dat" || s.Tier != key.Tier {
			t.Fatalf("live config: %+v", s)
		}
		found := false
		for _, v := range lock["sources"].([]any) {
			row := v.(map[string]any)
			if lockString(row, "name") == s.Name {
				found = s.Repository == lockString(row, "repository") && s.Revision == lockString(row, "revision") && s.SHA256 == lockString(row, "sha256")
			}
		}
		if !found {
			t.Fatalf("missing diagnostic pin: %s", s.Name)
		}
	}
	check := func(path, want string) {
		t.Helper()
		if _, err := configuredLiveFetch(lookup, path); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got %v", want, err)
		}
	}
	for _, key := range []string{"LOCAL_RU_INPUT_FILE", "LOCAL_BLOCK_INPUT_FILE", "GEOSITE_SHA_URL", keys[0].URL, keys[0].Output} {
		old := env[key]
		delete(env, key)
		check(lockPath, key)
		env[key] = old
	}
	env["LOCAL_RU_INPUT_FILE"] = root
	check(lockPath, "required local list missing")
	env["LOCAL_RU_INPUT_FILE"] = local
	old := env[keys[1].Output]
	env[keys[1].Output] = "out/./" + keys[0].Name + ".dat"
	check(lockPath, "not unique")
	env[keys[1].Output] = old
	bad := filepath.Join(root, "lock.json")
	lock["sources"] = lock["sources"].([]any)[1:]
	modified, err := json.Marshal(lock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, modified, 0600); err != nil {
		t.Fatal(err)
	}
	check(bad, "missing reviewed source")
	if err := os.WriteFile(bad, []byte(`{"schema":2}`), 0600); err != nil {
		t.Fatal(err)
	}
	check(bad, "unsupported input lock")
}

func TestLiveOutputPath(t *testing.T) {
	for input, want := range map[string]string{"": ".", "./": ".", "a//./b/": "a/b", "a/../b": "a/../b", "//a///b": "//a/b", "///a": "/a", "/": "/", "é/./b": "é/b"} {
		if got := liveOutputPath(input); got != want {
			t.Errorf("%q: %q != %q", input, got, want)
		}
	}
}
