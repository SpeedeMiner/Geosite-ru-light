package observability

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geosite-ru-light/data"
)

func updateApprovedManifest(path string, add []string, remove func(kind, host string) bool) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read approved manifest %s: %w", path, err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	comments := make([]string, 0, len(lines))
	rules := map[string]bool{}
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			comments = append(comments, line)
			continue
		}
		kind, host := ruleTarget(line)
		if kind != "full" && kind != "domain" {
			return fmt.Errorf("invalid approved manifest rule %q", line)
		}
		if remove == nil || !remove(kind, host) {
			rules[kind+":"+host] = true
		}
	}
	for _, rule := range add {
		rules[rule] = true
	}
	ordered := make([]string, 0, len(rules))
	for rule := range rules {
		ordered = append(ordered, rule)
	}
	sort.Strings(ordered)
	return atomicReplace(path, []byte(strings.Join(append(comments, ordered...), "\n")+"\n"))
}

func addRetiredDomain(path, host, rule, date string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if data.IsProtectedTLD(host) {
		return fmt.Errorf("refusing to retire protected TLD: %s", host)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read retired registry %s: %w", path, err)
	}
	var registry struct {
		Schema    int                     `json:"schema_version"`
		Domains   map[string]data.Entry   `json:"domains"`
		Completed map[string][]data.Entry `json:"completed,omitempty"`
	}
	if err := json.Unmarshal(raw, &registry); err != nil {
		return err
	}
	if registry.Schema != 1 || registry.Domains == nil {
		return fmt.Errorf("invalid retirement registry schema")
	}
	if _, exists := registry.Domains[host]; exists {
		return nil
	}
	day, err := time.Parse("2006-01-02", date)
	if err != nil {
		return fmt.Errorf("invalid retirement date %q", date)
	}
	evidence := sha256.Sum256([]byte("audit-dead:nxdomain:" + host + ":" + date))
	evidenceHex := hex.EncodeToString(evidence[:])
	identity := fmt.Sprintf("{\"evidence_sha256\":\"%s\",\"excluded_on\":\"%s\",\"host\":\"%s\",\"rule\":\"%s\"}", evidenceHex, date, host, rule)
	op := sha256.Sum256([]byte(identity))
	registry.Domains[host] = data.Entry{Rule: rule, Reason: "confirmed_service_closed", Status: "retired", ExcludedOn: date, NextReviewOn: day.AddDate(0, 0, 14).Format("2006-01-02"), EvidenceSHA: evidenceHex, OperationID: hex.EncodeToString(op[:]), OriginalSources: []string{"audit-dead"}, History: []json.RawMessage{}}
	out, err := json.MarshalIndent(registry, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	if _, err := data.Parse(out); err != nil {
		return fmt.Errorf("validate updated retirement registry: %w", err)
	}
	return atomicReplace(path, out)
}
