package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestConfiguredSources(t *testing.T) {
	want := []liveSource{
		{Name: "runetfreedom", URL: "GEOSITE_URL", Output: "INPUT_FILE", Tier: 1},
		{Name: "hydra", URL: "HYDRA_GEOSITE_URL", Output: "HYDRA_INPUT_FILE", Tier: 1},
		{Name: "grimbird", URL: "GRIMBIRD_GEOSITE_URL", Output: "GRIMBIRD_INPUT_FILE", Tier: 2},
		{Name: "mvrvntn", URL: "MVR_GEOSITE_URL", Output: "MVR_INPUT_FILE", Tier: 2},
		{Name: "yularzhi", URL: "YULARZHI_GEOSITE_URL", Output: "YULARZHI_INPUT_FILE", Tier: 2},
		{Name: "kirill", URL: "KIRILL_GEOSITE_URL", Output: "KIRILL_INPUT_FILE", Tier: 2},
		{Name: "davoyan", URL: "DAVOYAN_LEGACY_URL", Output: "DAVOYAN_LEGACY_INPUT_FILE", Tier: 2},
		{Name: "w1zardz", URL: "W1ZARDZ_RU_DIRECT_URL", Output: "W1ZARDZ_RU_DIRECT_INPUT_FILE", Tier: 2},
		{Name: "kyoresuas", URL: "KYORESUAS_RU_STANDARD_URL", Output: "KYORESUAS_RU_STANDARD_INPUT_FILE", Tier: 2},
	}
	got, err := configuredSources(func(key string) (string, bool) { return key, true })
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("inventory: %+v, err %v", got, err)
	}
	for _, row := range want {
		for _, missing := range []string{row.URL, row.Output} {
			got, err := configuredSources(func(key string) (string, bool) { return "", key != missing })
			if got != nil || err == nil || !strings.Contains(err.Error(), missing) {
				t.Fatalf("missing %s: %+v, err %v", missing, got, err)
			}
		}
	}
	got, err = configuredSources(func(string) (string, bool) { return "", true })
	if err != nil || len(got) != len(want) || got[0].URL != "" || got[0].Output != "" {
		t.Fatalf("explicit empty variables: %+v, err %v", got, err)
	}
}
