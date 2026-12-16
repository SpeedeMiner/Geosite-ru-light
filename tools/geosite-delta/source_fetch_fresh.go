package main

import (
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"strconv"
)

// Validate the existing isolated live-attribution prerequisite, not the
// publication freshness decision. The latter also accounts for warnings.
func requireFreshSources(input io.Reader, sources []liveSource) error {
	invalid := fmt.Errorf("live audit requires exactly nine configured fresh inputs")
	if len(sources) != 9 {
		return invalid
	}
	expected := make(map[string]string, len(sources))
	for _, source := range sources {
		expected[source.Name] = strconv.Itoa(source.Tier)
	}
	reader := csv.NewReader(input)
	reader.Comma = '\t'
	header, err := reader.Read()
	if err != nil {
		return invalid
	}
	columns := make(map[string]int, len(header))
	for i, name := range header {
		if _, exists := columns[name]; exists {
			return invalid
		}
		columns[name] = i
	}
	for _, name := range []string{"source", "tier", "status"} {
		if _, exists := columns[name]; !exists {
			return invalid
		}
	}
	for {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return invalid
		}
		name := row[columns["source"]]
		tier, exists := expected[name]
		if !exists || row[columns["tier"]] != tier || row[columns["status"]] != "fresh" {
			return invalid
		}
		delete(expected, name)
	}
	if len(expected) != 0 {
		return invalid
	}
	return nil
}

func requireFreshSourcesCommand(path string) error {
	sources, err := configuredSources(os.LookupEnv)
	if err != nil {
		return err
	}
	input, err := os.Open(path)
	if err != nil {
		return err
	}
	defer input.Close()
	return requireFreshSources(input, sources)
}
