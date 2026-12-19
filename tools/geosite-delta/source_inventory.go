package main

import (
	"encoding/json"
	"fmt"
	"os"
)

// configuredSources is the common inventory for live fetch, locked inputs,
// fingerprints and attribution. The lock remains the authority for pins.
func configuredSources(lookup func(string) (string, bool)) ([]liveSource, error) {
	pairs := []struct {
		name, url, output string
		tier              int
	}{
		{"runetfreedom", "GEOSITE_URL", "INPUT_FILE", 1},
		{"hydra", "HYDRA_GEOSITE_URL", "HYDRA_INPUT_FILE", 1},
		{"grimbird", "GRIMBIRD_GEOSITE_URL", "GRIMBIRD_INPUT_FILE", 2},
		{"mvrvntn", "MVR_GEOSITE_URL", "MVR_INPUT_FILE", 2},
		{"yularzhi", "YULARZHI_GEOSITE_URL", "YULARZHI_INPUT_FILE", 2},
		{"kirill", "KIRILL_GEOSITE_URL", "KIRILL_INPUT_FILE", 2},
		{"davoyan", "DAVOYAN_LEGACY_URL", "DAVOYAN_LEGACY_INPUT_FILE", 2},
		{"w1zardz", "W1ZARDZ_RU_DIRECT_URL", "W1ZARDZ_RU_DIRECT_INPUT_FILE", 2},
		{"kyoresuas", "KYORESUAS_RU_STANDARD_URL", "KYORESUAS_RU_STANDARD_INPUT_FILE", 2},
	}
	result := make([]liveSource, 0, len(pairs))
	for _, pair := range pairs {
		url, ok := lookup(pair.url)
		if !ok {
			return nil, fmt.Errorf("missing source environment variable %s", pair.url)
		}
		output, ok := lookup(pair.output)
		if !ok {
			return nil, fmt.Errorf("missing source environment variable %s", pair.output)
		}
		result = append(result, liveSource{Name: pair.name, URL: url, Output: output, Tier: pair.tier})
	}
	return result, nil
}

func sourceInventoryCommand() error {
	inventory, err := configuredSources(os.LookupEnv)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(inventory)
}
