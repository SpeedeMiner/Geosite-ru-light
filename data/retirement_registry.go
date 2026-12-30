// Package data binds the versioned retirement registry to the filter binary.
package data

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"golang.org/x/net/idna"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

//go:embed retired-domains.json
var registryJSON []byte

type Entry struct {
	Rule            string            `json:"rule"`
	Reason          string            `json:"reason"`
	Status          string            `json:"status"`
	ExcludedOn      string            `json:"excluded_on"`
	NextReviewOn    string            `json:"next_review_on"`
	EvidenceSHA     string            `json:"evidence_sha256"`
	OperationID     string            `json:"operation_id"`
	OriginalSources []string          `json:"original_sources"`
	History         []json.RawMessage `json:"history"`
}
type registry struct {
	Schema    int                `json:"schema_version"`
	Domains   map[string]Entry   `json:"domains"`
	Completed map[string][]Entry `json:"completed,omitempty"`
}

var label = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
var digest = regexp.MustCompile("^[0-9a-f]{64}$")
var numeric = regexp.MustCompile("^[0-9]+$")
var protected = strings.Fields("ru su by kz xn--90ais xn--80ao21a xn--p1ai moscow tatar xn--80adxhks xn--p1acf xn--d1acj3b xn--c1avg xn--j1aef xn--80aswg xn--80asehdb yandex sber local localhost internal arpa")

// IsProtectedTLD reports whether host's public suffix is reserved from retirement.
func IsProtectedTLD(host string) bool {
	parts := strings.Split(strings.ToLower(strings.TrimSuffix(host, ".")), ".")
	if len(parts) == 0 {
		return false
	}
	for _, tld := range protected {
		if parts[len(parts)-1] == tld {
			return true
		}
	}
	return false
}

func validHost(h string) bool {
	canonical, err := idna.Lookup.ToASCII(h)
	if err != nil || canonical != h {
		return false
	}
	parts := strings.Split(h, ".")
	if len(h) > 253 || len(parts) < 2 || numeric.MatchString(parts[len(parts)-1]) {
		return false
	}
	for _, p := range parts {
		if !label.MatchString(p) {
			return false
		}
	}
	if IsProtectedTLD(h) {
		return false
	}
	return true
}

// Reject duplicate keys at every depth, including unknown nested values.
func unique(d *json.Decoder, depth int) error {
	if depth > 16 {
		return fmt.Errorf("registry nesting limit")
	}
	t, err := d.Token()
	if err != nil {
		return err
	}
	switch t {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			k, err := d.Token()
			if err != nil {
				return err
			}
			name, ok := k.(string)
			if !ok || seen[name] {
				return fmt.Errorf("duplicate registry key %v", k)
			}
			seen[name] = true
			if err := unique(d, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	case json.Delim('['):
		for d.More() {
			if err := unique(d, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	}
	return nil
}

func Parse(raw []byte) (map[string]Entry, error) {
	if len(raw) == 0 || len(raw) > 16*1024*1024 || !utf8.Valid(raw) {
		return nil, fmt.Errorf("invalid retirement registry bytes")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if err := unique(d, 0); err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing registry JSON")
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var r registry
	if err := d.Decode(&r); err != nil {
		return nil, err
	}
	if r.Schema != 1 || r.Domains == nil || len(r.Domains) > 20000 {
		return nil, fmt.Errorf("invalid retirement registry schema")
	}
	seen := map[string]bool{}
	count := len(r.Domains)
	for h, history := range r.Completed {
		if _, ok := r.Domains[h]; !ok || len(history) == 0 {
			return nil, fmt.Errorf("invalid completed retirement generations")
		}
		count += len(history)
	}
	if count > 20000 {
		return nil, fmt.Errorf("retirement generation cap")
	}
	for h, current := range r.Domains {
		var previous *Entry
		for _, e := range append(append([]Entry{}, r.Completed[h]...), current) {
			if err := validateEntry(h, e); err != nil {
				return nil, err
			}
			if seen[e.OperationID] {
				return nil, fmt.Errorf("duplicate retirement generation")
			}
			seen[e.OperationID] = true
			if previous != nil {
				if previous.Status != "restored" {
					return nil, fmt.Errorf("previous generation not restored")
				}
				var event map[string]string
				if err := json.Unmarshal(previous.History[0], &event); err != nil {
					return nil, err
				}
				old, _ := time.Parse("2006-01-02", event["restored_on"])
				day, _ := time.Parse("2006-01-02", e.ExcludedOn)
				if day.Before(old.AddDate(0, 0, 1)) {
					return nil, fmt.Errorf("overlapping retirement generations")
				}
			}
			copy := e
			previous = &copy
		}
	}
	return r.Domains, nil
}

func validateEntry(h string, e Entry) error {
	if !validHost(h) || (e.Rule != "full:"+h && e.Rule != "domain:"+h) || (e.Reason != "confirmed_parked" && e.Reason != "confirmed_service_closed") || (e.Status != "retired" && e.Status != "restored") || !digest.MatchString(e.EvidenceSHA) || e.History == nil {
		return fmt.Errorf("invalid retirement entry %s", h)
	}
	t, err := time.Parse("2006-01-02", e.ExcludedOn)
	if err != nil {
		return err
	}
	due, err := time.Parse("2006-01-02", e.NextReviewOn)
	if err != nil || due.Before(t.AddDate(0, 0, 14)) {
		return fmt.Errorf("invalid review date %s", h)
	}
	// All identity values are validated ASCII and cannot escape JSON.
	identity := fmt.Sprintf("{\"evidence_sha256\":\"%s\",\"excluded_on\":\"%s\",\"host\":\"%s\",\"rule\":\"%s\"}", e.EvidenceSHA, e.ExcludedOn, h, e.Rule)
	hash := sha256.Sum256([]byte(identity))
	if hex.EncodeToString(hash[:]) != e.OperationID || len(e.OriginalSources) < 1 || len(e.OriginalSources) > 64 {
		return fmt.Errorf("invalid operation identity %s", h)
	}
	for i, s := range e.OriginalSources {
		if s == "" || utf8.RuneCountInString(s) > 200 || (i > 0 && e.OriginalSources[i-1] >= s) {
			return fmt.Errorf("invalid sources %s", h)
		}
	}
	if e.Status == "retired" {
		if len(e.History) != 0 {
			return fmt.Errorf("unexpected retirement history %s", h)
		}
	} else {
		if e.Rule != "full:"+h || len(e.History) != 1 {
			return fmt.Errorf("invalid restoration scope %s", h)
		}
		var event map[string]string
		if err := json.Unmarshal(e.History[0], &event); err != nil || len(event) != 4 {
			return fmt.Errorf("invalid recovery event %s", h)
		}
		day, err := time.Parse("2006-01-02", event["restored_on"])
		if err != nil || day.Before(due) || event["operation_id"] != e.OperationID || !digest.MatchString(event["evidence_sha256"]) {
			return fmt.Errorf("invalid recovery evidence %s", h)
		}
		raw := fmt.Sprintf("{\"evidence_sha256\":\"%s\",\"operation_id\":\"%s\",\"restored_on\":\"%s\"}", event["evidence_sha256"], e.OperationID, event["restored_on"])
		hash := sha256.Sum256([]byte(raw))
		if hex.EncodeToString(hash[:]) != event["recovery_id"] {
			return fmt.Errorf("invalid recovery identity %s", h)
		}
	}
	return nil
}

func Embedded() (map[string]Entry, error) { return Parse(registryJSON) }
