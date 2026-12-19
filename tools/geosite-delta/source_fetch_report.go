package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
)

// This is an observation of live inputs, never a publication authorization.
// Keep the original Python report's field order, types and JSON encoding.
type discoverySourceRow struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	Output    string `json:"output"`
	Size      int64  `json:"size"`
	Changed   bool   `json:"changed"`
	Source    string `json:"source"`
	Tier      string `json:"tier"`
	Status    string `json:"status"`
	SHA256    string `json:"sha256"`
	FetchedAt string `json:"fetched_at_unix"`
}

type liveDiscoveryReport struct {
	Schema      int                  `json:"schema"`
	Mode        string               `json:"mode"`
	Revision    string               `json:"domain_list_community_revision"`
	TreeChanged bool                 `json:"tree_changed"`
	Sources     []discoverySourceRow `json:"sources"`
}

func liveDiscoveryReportBytes(raw []byte, sources []liveSource, revision string, observations io.Reader) ([]byte, error) {
	if !lockedRevision.MatchString(revision) {
		return nil, fmt.Errorf("invalid observed v2fly revision")
	}
	if err := validateInputLock(bytes.NewReader(raw)); err != nil {
		return nil, err
	}
	lock, err := storeJSON(raw)
	if err != nil {
		return nil, err
	}
	pins := make(map[string]string)
	for _, value := range lock["sources"].([]any) {
		row := value.(map[string]any)
		pins[lockString(row, "name")] = lockString(row, "sha256")
	}
	reader := csv.NewReader(observations)
	reader.Comma = '\t'
	header, err := reader.Read()
	if err != nil || !slices.Equal(header, []string{"source", "tier", "status", "sha256", "fetched_at_unix"}) {
		return nil, fmt.Errorf("invalid live source observation header")
	}
	observed := make(map[string][]string)
	for {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if _, exists := observed[row[0]]; exists {
			return nil, fmt.Errorf("duplicate live source observation: %s", row[0])
		}
		observed[row[0]] = row
	}
	report := liveDiscoveryReport{Schema: 1, Mode: "discovery", Revision: revision,
		TreeChanged: revision != lockString(lock["domain_list_community"].(map[string]any), "revision"),
		Sources:     make([]discoverySourceRow, 0, len(sources))}
	for _, source := range sources {
		row, ok := observed[source.Name]
		pin, pinned := pins[source.Name]
		if !ok || !pinned {
			return nil, fmt.Errorf("missing live source observation or reviewed pin: %s", source.Name)
		}
		output := liveOutputPath(source.Output)
		info, err := os.Stat(output)
		if err != nil {
			return nil, err
		}
		report.Sources = append(report.Sources, discoverySourceRow{
			Name: source.Name, URL: source.URL, Output: output, Size: info.Size(), Changed: row[3] != pin,
			Source: row[0], Tier: row[1], Status: row[2], SHA256: row[3], FetchedAt: row[4],
		})
		delete(observed, source.Name)
	}
	if len(observed) != 0 {
		return nil, fmt.Errorf("unexpected live source observations")
	}
	// fingerprintJSON preserves Python ensure_ascii and avoids HTML escaping;
	// the struct field order is retained when adding the original indentation.
	compact, err := fingerprintJSON(report)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := json.Indent(&out, compact, "", "  "); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}

func liveDiscoveryReportCommand(revision string) error {
	raw, err := os.ReadFile("data/geosite-inputs.lock.json")
	if err != nil {
		return err
	}
	sources, err := configuredSources(os.LookupEnv)
	if err != nil {
		return err
	}
	input, err := os.Open("geosite_RU_source_fetch.tsv")
	if err != nil {
		return err
	}
	defer input.Close()
	data, err := liveDiscoveryReportBytes(raw, sources, revision, input)
	if err != nil {
		return err
	}
	return os.WriteFile("geosite_RU_inputs.json", data, 0666)
}
