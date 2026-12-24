package formats

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"
)

var candidateCategory = regexp.MustCompile(`^[A-Z0-9]+(-[A-Z0-9]+)*$`)

// Unlike the historical decoder, validate the wire fields before indexing.
// Protobuf unmarshal alone silently merges repeated singular fields and
// retains unknown fields, neither of which belongs in a Light candidate.
func candidateBytes(data []byte, field protowire.Number) ([]byte, []byte, error) {
	num, typ, n := protowire.ConsumeTag(data)
	if n < 0 || num != field || typ != protowire.BytesType {
		return nil, nil, fmt.Errorf("unexpected candidate protobuf field")
	}
	value, m := protowire.ConsumeBytes(data[n:])
	if m < 0 {
		return nil, nil, fmt.Errorf("truncated candidate protobuf field")
	}
	return value, data[n+m:], nil
}

func candidateRule(data []byte, canonical bool) (string, uint64, error) {
	var kind uint64
	var host string
	var seenType, seenValue bool
	for len(data) > 0 {
		num, typ, n := protowire.ConsumeTag(data)
		if n < 0 {
			return "", 0, fmt.Errorf("invalid candidate rule tag")
		}
		switch {
		case num == 1 && typ == protowire.VarintType && !seenType:
			value, m := protowire.ConsumeVarint(data[n:])
			if m < 0 {
				return "", 0, fmt.Errorf("invalid candidate rule type")
			}
			kind = value
			seenType = true
			data = data[n+m:]
		case num == 2 && typ == protowire.BytesType && !seenValue:
			value, rest, err := candidateBytes(data, 2)
			if err != nil {
				return "", 0, err
			}
			host = string(value)
			seenValue = true
			data = rest
		default:
			return "", 0, fmt.Errorf("unexpected or duplicate candidate rule field")
		}
	}
	if !seenType || !seenValue || (kind != 2 && kind != 3) || host == "" ||
		!utf8.ValidString(host) || (canonical && host != strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")) {
		return "", 0, fmt.Errorf("invalid or noncanonical candidate rule %q", host)
	}
	return host, kind, nil
}

func decodeCandidateData(data []byte) (map[string]rules, error) {
	return decodeTypedData(data, true)
}

// Format export preserves original typed strings; candidate gates additionally
// require canonical names. Both paths reject unknown and duplicate wire fields.
func decodeTypedData(data []byte, canonical bool) (map[string]rules, error) {
	out := make(map[string]rules)
	for len(data) > 0 {
		site, rest, err := candidateBytes(data, 1)
		if err != nil {
			return nil, err
		}
		data = rest
		var category string
		var seenCategory bool
		r := rules{Roots: map[string]bool{}, Full: map[string]bool{}, Opaque: map[string]bool{}}
		for len(site) > 0 {
			num, _, n := protowire.ConsumeTag(site)
			if n < 0 || (num != 1 && num != 2) {
				return nil, fmt.Errorf("unexpected candidate category field")
			}
			value, tail, e := candidateBytes(site, num)
			if e != nil {
				return nil, e
			}
			site = tail
			if num == 1 {
				if seenCategory {
					return nil, fmt.Errorf("duplicate candidate category name field")
				}
				category = string(value)
				seenCategory = true
				continue
			}
			host, kind, e := candidateRule(value, canonical)
			if e != nil {
				return nil, fmt.Errorf("category %q: %w", category, e)
			}
			target := r.Roots
			if kind == 3 {
				target = r.Full
			}
			if target[host] {
				return nil, fmt.Errorf("duplicate candidate rule %s: %s", category, host)
			}
			target[host] = true
		}
		if !seenCategory || !candidateCategory.MatchString(category) {
			return nil, fmt.Errorf("invalid candidate category %q", category)
		}
		if _, ok := out[category]; ok {
			return nil, fmt.Errorf("duplicate candidate category %s", category)
		}
		if len(r.Roots)+len(r.Full) == 0 {
			return nil, fmt.Errorf("empty candidate category %s", category)
		}
		out[category] = r
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty candidate DAT")
	}
	return out, nil
}

func decodeCandidate(path string) (map[string]rules, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return decodeCandidateData(data)
}

func DecodeCandidate(path string) (map[string]Rules, error) { return decodeCandidate(path) }
func DecodeTypedData(data []byte, canonical bool) (map[string]Rules, error) {
	return decodeTypedData(data, canonical)
}
func CandidateBytes(data []byte, field protowire.Number) ([]byte, []byte, error) {
	return candidateBytes(data, field)
}

var CandidateCategory = candidateCategory
