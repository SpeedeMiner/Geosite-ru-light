package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
)

const (
	registrationPSLSHA256           = "c1e3aa6a18d19510d1a1dd43ed6e89d1ac2a3dcad9d9b92b7509759b0599899f"
	registrationPSLCompressedSHA256 = "22a243fb32b2799dfec555a554f1e49400f8d3c9e9b6250eb0fcd8329235e5d6"
	registrationPSLMaxSnapshot      = 256 * 1024
	registrationPSLCompressedBytes  = 36588
	registrationPSLPartCount        = 13
	registrationPSLMaxRaw           = 96 * 1024
	registrationPSLMaxHosts         = 256
	registrationPSLICANNRules       = 7333
	registrationPSLPrivateRules     = 1480
)

// Mozilla's 2019-12-21 PSL snapshot is converted to IDNA-2003 ASCII once,
// preserving the original ICANN and PRIVATE sections. The MPL-2.0 license is
// shipped alongside the data file.
//
//go:embed public_suffix_list_idna2003.dat.gz.b64.*
var registrationPSLFiles embed.FS

type registrationPSLNode struct {
	negate   bool
	children map[string]*registrationPSLNode
}

type registrationPSLData struct {
	icann *registrationPSLNode
	full  *registrationPSLNode
}

type registrationPSLRecord struct {
	Root       *string `json:"root"`
	SharedZone bool    `json:"shared_zone"`
}

var (
	registrationPSLOnce   sync.Once
	registrationPSLLoaded *registrationPSLData
	registrationPSLError  error
)

func registrationPSLAdd(root *registrationPSLNode, rule string) error {
	negate := false
	if strings.HasPrefix(rule, "!") {
		negate = true
		rule = strings.TrimPrefix(rule, "!")
	}
	if rule == "" {
		return fmt.Errorf("empty PSL rule")
	}
	labels := strings.Split(rule, ".")
	node := root
	for i := len(labels) - 1; i >= 0; i-- {
		label := labels[i]
		if label == "" || label != strings.ToLower(label) || (label != "*" && strings.ContainsAny(label, "! /\\\t\r\n")) {
			return fmt.Errorf("invalid PSL rule %q", rule)
		}
		if node.children == nil {
			node.children = make(map[string]*registrationPSLNode)
		}
		child := node.children[label]
		if child == nil {
			child = &registrationPSLNode{}
			node.children[label] = child
		}
		node = child
	}
	node.negate = negate
	return nil
}

func registrationPSLParse(raw []byte) (*registrationPSLData, error) {
	icann := &registrationPSLNode{}
	full := &registrationPSLNode{}
	section := ""
	icannRules, privateRules := 0, 0
	for lineNo, rawLine := range bytes.Split(raw, []byte{'\n'}) {
		line := strings.TrimSpace(string(rawLine))
		switch line {
		case "// ===BEGIN ICANN DOMAINS===":
			if section != "" {
				return nil, fmt.Errorf("unexpected ICANN section start at line %d", lineNo+1)
			}
			section = "icann"
			continue
		case "// ===END ICANN DOMAINS===":
			if section != "icann" {
				return nil, fmt.Errorf("unexpected ICANN section end at line %d", lineNo+1)
			}
			section = ""
			continue
		case "// ===BEGIN PRIVATE DOMAINS===":
			if section != "" {
				return nil, fmt.Errorf("unexpected PRIVATE section start at line %d", lineNo+1)
			}
			section = "private"
			continue
		case "// ===END PRIVATE DOMAINS===":
			if section != "private" {
				return nil, fmt.Errorf("unexpected PRIVATE section end at line %d", lineNo+1)
			}
			section = ""
			continue
		}
		if line == "" || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "#") {
			continue
		}
		if section != "icann" && section != "private" {
			return nil, fmt.Errorf("PSL rule outside a section at line %d", lineNo+1)
		}
		rule := strings.Fields(line)[0]
		if err := registrationPSLAdd(full, rule); err != nil {
			return nil, fmt.Errorf("PSL line %d: %w", lineNo+1, err)
		}
		if section == "icann" {
			if err := registrationPSLAdd(icann, rule); err != nil {
				return nil, fmt.Errorf("PSL line %d: %w", lineNo+1, err)
			}
			icannRules++
		} else {
			privateRules++
		}
	}
	if section != "" || icannRules != registrationPSLICANNRules || privateRules != registrationPSLPrivateRules {
		return nil, fmt.Errorf("PSL inventory mismatch: ICANN=%d PRIVATE=%d", icannRules, privateRules)
	}
	return &registrationPSLData{icann: icann, full: full}, nil
}

func registrationPSLLoad() (*registrationPSLData, error) {
	registrationPSLOnce.Do(func() {
		entries, err := registrationPSLFiles.ReadDir(".")
		if err != nil {
			registrationPSLError = err
			return
		}
		var encoded strings.Builder
		partCount := 0
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasPrefix(name, "public_suffix_list_idna2003.dat.gz.b64.") || strings.HasSuffix(name, ".manifest") {
				continue
			}
			part, readErr := registrationPSLFiles.ReadFile(name)
			if readErr != nil {
				registrationPSLError = readErr
				return
			}
			encoded.Write(part)
			partCount++
		}
		if partCount != registrationPSLPartCount || encoded.Len() != base64.StdEncoding.EncodedLen(registrationPSLCompressedBytes) {
			registrationPSLError = fmt.Errorf("invalid embedded PSL chunk inventory")
			return
		}
		compressed, err := base64.StdEncoding.DecodeString(encoded.String())
		if err != nil || len(compressed) != registrationPSLCompressedBytes {
			registrationPSLError = fmt.Errorf("invalid base64-encoded PSL snapshot")
			return
		}
		compressedSum := sha256.Sum256(compressed)
		if hex.EncodeToString(compressedSum[:]) != registrationPSLCompressedSHA256 {
			registrationPSLError = fmt.Errorf("pinned compressed PSL snapshot digest mismatch")
			return
		}
		reader, err := gzip.NewReader(bytes.NewReader(compressed))
		if err != nil {
			registrationPSLError = err
			return
		}
		raw, err := io.ReadAll(io.LimitReader(reader, registrationPSLMaxSnapshot+1))
		closeErr := reader.Close()
		if err != nil || closeErr != nil || len(raw) > registrationPSLMaxSnapshot {
			registrationPSLError = fmt.Errorf("invalid compressed PSL snapshot")
			return
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != registrationPSLSHA256 {
			registrationPSLError = fmt.Errorf("pinned PSL snapshot digest mismatch")
			return
		}
		registrationPSLLoaded, registrationPSLError = registrationPSLParse(raw)
	})
	return registrationPSLLoaded, registrationPSLError
}

// registrationPSLSuffix follows the publicsuffix2 trie semantics: a matching
// intermediate node is a positive rule, exact nodes override wildcards at the
// same depth, and exception nodes are negative. Unknown TLDs are rejected in
// strict mode rather than receiving the prevailing '*' rule.
func registrationPSLSuffix(root *registrationPSLNode, host string, strict bool) string {
	parts := strings.Split(strings.Trim(host, "."), ".")
	if len(parts) == 0 || parts[len(parts)-1] == "" {
		return ""
	}
	if strict {
		if root == nil || root.children[parts[len(parts)-1]] == nil {
			return ""
		}
	}
	matches := make([]int8, len(parts))
	for i := range matches {
		matches[i] = -1
	}
	var walk func(*registrationPSLNode, int)
	walk = func(parent *registrationPSLNode, depth int) {
		if depth == 1 {
			matches[len(parts)-1] = 0
		}
		if parent == nil || len(parent.children) == 0 || depth > len(parts) {
			return
		}
		index := len(parts) - depth
		for _, label := range []string{"*", parts[index]} {
			child := parent.children[label]
			if child == nil {
				continue
			}
			if child.negate {
				matches[index] = 1
			} else {
				matches[index] = 0
			}
			walk(child, depth+1)
		}
	}
	walk(root, 1)
	for i, match := range matches {
		if match == 0 {
			return strings.Join(parts[i:], ".")
		}
	}
	return ""
}

func registrationPSLResolve(hosts []string) (map[string]registrationPSLRecord, error) {
	if len(hosts) > registrationPSLMaxHosts {
		return nil, fmt.Errorf("too many PSL hosts")
	}
	data, err := registrationPSLLoad()
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(hosts))
	out := make(map[string]registrationPSLRecord, len(hosts))
	for _, host := range hosts {
		if host == "" || host != strings.ToLower(host) || seen[host] {
			return nil, fmt.Errorf("invalid or duplicate PSL host")
		}
		seen[host] = true
		record := registrationPSLRecord{}
		if vpnValidHost(host) {
			if suffix := registrationPSLSuffix(data.icann, host, true); suffix != "" {
				parts := strings.Split(host, ".")
				suffixParts := strings.Count(suffix, ".") + 1
				if len(parts) > suffixParts {
					root := strings.Join(parts[len(parts)-suffixParts-1:], ".")
					if !compactDiscoveryTarget(host) {
						record.Root = &root
					}
				}
			}
			if suffix := registrationPSLSuffix(data.full, host, true); suffix == host {
				record.SharedZone = true
			}
		}
		out[host] = record
	}
	return out, nil
}

func registrationPSLResolveAll(hosts []string) (map[string]registrationPSLRecord, error) {
	seen := make(map[string]bool, len(hosts))
	unique := make([]string, 0, len(hosts))
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		unique = append(unique, h)
	}
	out := make(map[string]registrationPSLRecord, len(unique))
	for start := 0; start < len(unique); start += registrationPSLMaxHosts {
		end := start + registrationPSLMaxHosts
		if end > len(unique) {
			end = len(unique)
		}
		chunk, err := registrationPSLResolve(unique[start:end])
		if err != nil {
			return nil, err
		}
		for k, v := range chunk {
			out[k] = v
		}
	}
	return out, nil
}

func registrationPSLCommand() error {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, registrationPSLMaxRaw+1))
	if err != nil || len(raw) > registrationPSLMaxRaw {
		return fmt.Errorf("PSL request too large")
	}
	var req struct {
		Hosts []string `json:"hosts"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil || decoder.Decode(new(any)) != io.EOF || req.Hosts == nil {
		return fmt.Errorf("invalid PSL request")
	}
	value, err := registrationPSLResolve(req.Hosts)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"value": value, "counts": registrationCounts{}})
}
