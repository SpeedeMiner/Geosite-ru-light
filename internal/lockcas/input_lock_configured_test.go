package lockcas

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestConfiguredReviewedResolve(t *testing.T) {
	raw, err := os.ReadFile("../../data/geosite-inputs.lock.json")
	if err != nil {
		t.Fatal(err)
	}
	lock, err := StoreJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	keys := []string{"GEOSITE_URL", "HYDRA_GEOSITE_URL", "GRIMBIRD_GEOSITE_URL", "MVR_GEOSITE_URL", "YULARZHI_GEOSITE_URL", "KIRILL_GEOSITE_URL", "DAVOYAN_LEGACY_URL", "W1ZARDZ_RU_DIRECT_URL", "KYORESUAS_RU_STANDARD_URL"}
	outputs := []string{"INPUT_FILE", "HYDRA_INPUT_FILE", "GRIMBIRD_INPUT_FILE", "MVR_INPUT_FILE", "YULARZHI_INPUT_FILE", "KIRILL_INPUT_FILE", "DAVOYAN_LEGACY_INPUT_FILE", "W1ZARDZ_RU_DIRECT_INPUT_FILE", "KYORESUAS_RU_STANDARD_INPUT_FILE"}
	names := []string{"runetfreedom", "hydra", "grimbird", "mvrvntn", "yularzhi", "kirill", "davoyan", "w1zardz", "kyoresuas"}
	rows := map[string]string{}
	for _, v := range lock["sources"].([]any) {
		row := v.(map[string]any)
		rows[LockString(row, "name")] = LockString(row, "output")
	}
	if len(rows) != len(keys) {
		t.Fatal("fixture inventory changed")
	}
	env := map[string]string{"GEOSITE_LOCKED_SNAPSHOT_DIR": "snapshot", "GEOSITE_DURABLE_INPUT_DIR": "store", "GEOSITE_RELEASE_CAS": "true"}
	for i, name := range names {
		env[keys[i]] = "https://example.test/live"
		env[outputs[i]] = "./" + rows[name]
	}
	lookup := func(key string) (string, bool) { v, ok := env[key]; return v, ok }
	c, err := configuredReviewedResolve(raw, lookup, true)
	if err != nil {
		t.Fatal(err)
	}
	if c.Lock != string(raw) || c.ReportJSON != string(raw) || !c.RequireDurable || !c.Release || c.Snapshot != "snapshot" || c.Store != "store" {
		t.Fatal("config or pinned report changed")
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		t.Fatal(err)
	}
	c, err = configuredReviewedResolve(compact.Bytes(), lookup, false)
	if err != nil || c.Lock != compact.String() || c.ReportJSON != string(raw) || c.RequireDurable {
		t.Fatalf("compact lock: %v", err)
	}
	env["INPUT_FILE"] = "wrong.dat"
	if _, err := configuredReviewedResolve(raw, lookup, false); err == nil || !strings.Contains(err.Error(), "does not match configured") {
		t.Fatalf("mismatched inventory: %v", err)
	}
	delete(env, "GEOSITE_URL")
	if _, err := configuredReviewedResolve(raw, lookup, false); err == nil || !strings.Contains(err.Error(), "GEOSITE_URL") {
		t.Fatalf("missing environment: %v", err)
	}
	if _, err := configuredReviewedResolve([]byte("{}"), lookup, false); err == nil {
		t.Fatal("accepted invalid lock")
	}
}
