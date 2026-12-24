package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"
)

// canonicalJSON encodes value as sorted, compact, ensure_ascii=True JSON
// matching Python's json.dumps(..., sort_keys=True, separators=(",", ":"))
// without a trailing newline.
func canonicalJSON(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	var result strings.Builder
	for _, r := range strings.TrimSuffix(buf.String(), "\n") {
		if r < 127 {
			result.WriteRune(r)
		} else if r <= 0xffff {
			fmt.Fprintf(&result, `\u%04x`, r)
		} else {
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&result, `\u%04x\u%04x`, hi, lo)
		}
	}
	return []byte(result.String()), nil
}

// canonicalJSONLine encodes value via canonicalJSON with a trailing newline.
func canonicalJSONLine(value any) ([]byte, error) {
	raw, err := canonicalJSON(value)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// canonicalJSONRawLine encodes value with HTML escaping disabled and a trailing
// newline, preserving UTF-8 characters as emitted by encoding/json.
func canonicalJSONRawLine(value any) ([]byte, error) {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// canonicalJSONUTF8 encodes value as compact UTF-8 JSON without a trailing
// newline, unescaping U+2028 and U+2029 to match Python ensure_ascii=False.
func canonicalJSONUTF8(value any) ([]byte, error) {
	raw, err := canonicalJSONRawLine(value)
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimSuffix(raw, []byte{'\n'})
	var out bytes.Buffer
	for i := 0; i < len(raw); {
		if raw[i] != '\\' {
			out.WriteByte(raw[i])
			i++
			continue
		}
		start := i
		for i < len(raw) && raw[i] == '\\' {
			i++
		}
		count := i - start
		out.Write(raw[start : i-count%2])
		if count%2 == 1 && (bytes.HasPrefix(raw[i:], []byte("u2028")) || bytes.HasPrefix(raw[i:], []byte("u2029"))) {
			if raw[i+4] == '8' {
				out.WriteRune('\u2028')
			} else {
				out.WriteRune('\u2029')
			}
			i += 5
		} else if count%2 == 1 {
			out.WriteByte('\\')
		}
	}
	return out.Bytes(), nil
}

var errTrailingJSON = errors.New("trailing JSON data")

func newStrictJSONDecoder(raw []byte) *json.Decoder {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	return decoder
}

func decodeStrictJSON(raw []byte, dst any) error {
	return decodeStrictJSONFields(raw, dst, false)
}

func decodeStrictJSONDisallowUnknown(raw []byte, dst any) error {
	return decodeStrictJSONFields(raw, dst, true)
}

func decodeStrictJSONFields(raw []byte, dst any, disallowUnknown bool) error {
	decoder := newStrictJSONDecoder(raw)
	if disallowUnknown {
		decoder.DisallowUnknownFields()
	}
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errTrailingJSON
	}
	return nil
}

func decodeStrictJSONReader(reader io.Reader, dst any) error {
	raw, err := io.ReadAll(reader)
	if err != nil {
		return err
	}
	return decodeStrictJSON(raw, dst)
}
