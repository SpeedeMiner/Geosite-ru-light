package main

import (
	"bytes"
	"fmt"
	"os"
	"strings"
)

// Match pathlib.Path's POSIX spelling without collapsing '..' across symlinks.
func liveOutputPath(value string) string {
	prefix := ""
	if strings.HasPrefix(value, "/") {
		prefix = "/"
		if strings.HasPrefix(value, "//") && !strings.HasPrefix(value, "///") {
			prefix = "//"
		}
	}
	var parts []string
	for _, part := range strings.Split(value, "/") {
		if part != "" && part != "." {
			parts = append(parts, part)
		}
	}
	result := prefix + strings.Join(parts, "/")
	if result == "" {
		return "."
	}
	return result
}

// Live URLs come from the configured inventory, not the reviewed lock. Bind
// only diagnostic pins from the validated lock, as the compatibility CLI did.
func configuredLiveFetch(lookup func(string) (string, bool), lockPath string) (liveConfig, error) {
	for _, key := range []string{"LOCAL_RU_INPUT_FILE", "LOCAL_BLOCK_INPUT_FILE"} {
		path, ok := lookup(key)
		if !ok {
			return liveConfig{}, fmt.Errorf("missing source environment variable %s", key)
		}
		info, err := os.Stat(liveOutputPath(path))
		if err != nil || !info.Mode().IsRegular() {
			return liveConfig{}, fmt.Errorf("required local list missing: %s", path)
		}
	}
	sources, err := configuredSources(lookup)
	if err != nil {
		return liveConfig{}, err
	}
	outputs := map[string]bool{}
	for i := range sources {
		sources[i].Output = liveOutputPath(sources[i].Output)
		if outputs[sources[i].Output] {
			return liveConfig{}, fmt.Errorf("source output paths are not unique")
		}
		outputs[sources[i].Output] = true
	}
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		return liveConfig{}, err
	}
	if err := validateInputLock(bytes.NewReader(raw)); err != nil {
		return liveConfig{}, err
	}
	lock, err := storeJSON(raw)
	if err != nil {
		return liveConfig{}, err
	}
	rows := map[string]map[string]any{}
	for _, value := range lock["sources"].([]any) {
		row := value.(map[string]any)
		rows[lockString(row, "name")] = row
	}
	for i := range sources {
		s := &sources[i]
		row, ok := rows[s.Name]
		if !ok {
			return liveConfig{}, fmt.Errorf("missing reviewed source %s", s.Name)
		}
		s.Repository = lockString(row, "repository")
		s.Revision = lockString(row, "revision")
		s.SHA256 = lockString(row, "sha256")
	}
	shaURL, ok := lookup("GEOSITE_SHA_URL")
	if !ok {
		return liveConfig{}, fmt.Errorf("missing source environment variable GEOSITE_SHA_URL")
	}
	return liveConfig{Sources: sources, RunetSHAURL: shaURL}, nil
}
