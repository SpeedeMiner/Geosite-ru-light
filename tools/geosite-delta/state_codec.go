package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

const (
	stateCodecMax      = 16 * 1024 * 1024
	stateCodecDepth    = 64
	stateCodecObjects  = 20000
	stateCodecRef      = "$core_snapshot_sha256"
	stateCodecEncoding = "core-snapshot-sha256-v1"
)

// The Python authority boundary supplies its existing canonical JSON, including
// exact number spellings. UseNumber preserves these spellings and avoids float
// rounding in receipt digests. Reject noncanonical input rather than silently
// accepting duplicate keys, invalid Unicode or an altered logical digest.
func stateCodecCanonical(value any) ([]byte, error) {
	raw, err := fingerprintJSON(value)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func stateCodecParse(raw []byte) (map[string]any, error) {
	if len(raw) == 0 || len(raw) > stateCodecMax {
		return nil, fmt.Errorf("state bytes exceed limit")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value map[string]any
	if err := d.Decode(&value); err != nil || value == nil || d.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("invalid state document")
	}
	canonical, err := stateCodecCanonical(value)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, fmt.Errorf("noncanonical state JSON")
	}
	return value, nil
}

func stateCodecEncode(state map[string]any) (map[string]any, error) {
	if state["schema_version"] != json.Number("1") && state["schema_version"] != json.Number("2") {
		return nil, fmt.Errorf("invalid logical state version")
	}
	raw, err := stateCodecCanonical(state)
	if err != nil || len(raw) > stateCodecMax {
		return nil, fmt.Errorf("expanded state exceeds size limit")
	}
	objects := map[string]any{}
	var walk func(any, int, bool) (any, error)
	walk = func(value any, depth int, inside bool) (any, error) {
		if depth > stateCodecDepth {
			return nil, fmt.Errorf("state nesting exceeds limit")
		}
		switch v := value.(type) {
		case map[string]any:
			if _, exists := v[stateCodecRef]; exists {
				return nil, fmt.Errorf("reserved storage reference in logical state")
			}
			out := make(map[string]any, len(v))
			for k, item := range v {
				if snapshot, ok := item.(map[string]any); k == "core_snapshot" && ok {
					if inside {
						return nil, fmt.Errorf("nested core snapshot")
					}
					if _, err := walk(snapshot, depth+1, true); err != nil {
						return nil, err
					}
					b, err := stateCodecCanonical(snapshot)
					if err != nil {
						return nil, err
					}
					key := fingerprintSHA(b)
					if prior, exists := objects[key]; exists {
						p, err := stateCodecCanonical(prior)
						if err != nil || !bytes.Equal(p, b) {
							return nil, fmt.Errorf("snapshot hash collision")
						}
					}
					objects[key] = snapshot
					if len(objects) > stateCodecObjects {
						return nil, fmt.Errorf("snapshot table exceeds limit")
					}
					out[k] = map[string]any{stateCodecRef: key}
				} else {
					child, err := walk(item, depth+1, inside)
					if err != nil {
						return nil, err
					}
					out[k] = child
				}
			}
			return out, nil
		case []any:
			out := make([]any, len(v))
			for i, item := range v {
				child, err := walk(item, depth+1, inside)
				if err != nil {
					return nil, err
				}
				out[i] = child
			}
			return out, nil
		default:
			return value, nil
		}
	}
	body, err := walk(state, 0, false)
	if err != nil {
		return nil, err
	}
	return map[string]any{"schema_version": json.Number("3"), "encoding": stateCodecEncoding, "logical_sha256": fingerprintSHA(raw), "state": body, "core_snapshots": objects}, nil
}

func stateCodecDecode(envelope map[string]any) (map[string]any, error) {
	if len(envelope) != 5 {
		return nil, fmt.Errorf("invalid state envelope")
	}
	for _, k := range []string{"schema_version", "encoding", "logical_sha256", "state", "core_snapshots"} {
		if _, ok := envelope[k]; !ok {
			return nil, fmt.Errorf("invalid state envelope")
		}
	}
	if envelope["schema_version"] != json.Number("3") || envelope["encoding"] != stateCodecEncoding {
		return nil, fmt.Errorf("unsupported storage version")
	}
	objects, ok := envelope["core_snapshots"].(map[string]any)
	if !ok || len(objects) > stateCodecObjects {
		return nil, fmt.Errorf("invalid snapshot table")
	}
	snapshots := make(map[string][]byte, len(objects))
	for key, value := range objects {
		_, ok := value.(map[string]any)
		raw, err := stateCodecCanonical(value)
		if !ok || err != nil || fingerprintSHA(raw) != key {
			return nil, fmt.Errorf("invalid snapshot digest")
		}
		snapshots[key] = raw
	}
	budget := stateCodecMax
	used := map[string]bool{}
	var walk func(any, int, string) (any, error)
	walk = func(value any, depth int, field string) (any, error) {
		if depth > stateCodecDepth {
			return nil, fmt.Errorf("state nesting exceeds limit")
		}
		budget--
		if budget < 0 {
			return nil, fmt.Errorf("expanded state exceeds size limit")
		}
		switch v := value.(type) {
		case map[string]any:
			if ref, exists := v[stateCodecRef]; exists {
				if field != "core_snapshot" || len(v) != 1 {
					return nil, fmt.Errorf("reference outside core_snapshot")
				}
				key, ok := ref.(string)
				raw, found := snapshots[key]
				if !ok || !found {
					return nil, fmt.Errorf("unknown snapshot reference")
				}
				budget -= len(raw)
				if budget < 0 {
					return nil, fmt.Errorf("expanded state exceeds size limit")
				}
				used[key] = true
				return stateCodecParse(raw)
			}
			out := make(map[string]any, len(v))
			for k, item := range v {
				b, err := stateCodecCanonical(k)
				if err != nil {
					return nil, err
				}
				budget -= len(b) + 1
				child, err := walk(item, depth+1, k)
				if err != nil {
					return nil, err
				}
				out[k] = child
			}
			return out, nil
		case []any:
			out := make([]any, len(v))
			for i, item := range v {
				child, err := walk(item, depth+1, "")
				if err != nil {
					return nil, err
				}
				out[i] = child
			}
			return out, nil
		default:
			b, err := stateCodecCanonical(value)
			if err != nil {
				return nil, err
			}
			budget -= len(b)
			if budget < 0 {
				return nil, fmt.Errorf("expanded state exceeds size limit")
			}
			return value, nil
		}
	}
	value, err := walk(envelope["state"], 0, "")
	if err != nil {
		return nil, err
	}
	state, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("invalid state document")
	}
	raw, err := stateCodecCanonical(state)
	if err != nil || budget < 0 || len(raw) > stateCodecMax {
		return nil, fmt.Errorf("expanded state exceeds size limit")
	}
	if len(used) != len(objects) {
		return nil, fmt.Errorf("unused snapshot objects")
	}
	if envelope["logical_sha256"] != fingerprintSHA(raw) {
		return nil, fmt.Errorf("logical state digest mismatch")
	}
	encoded, err := stateCodecEncode(state)
	if err != nil {
		return nil, err
	}
	a, err := stateCodecCanonical(encoded)
	if err != nil {
		return nil, err
	}
	b, err := stateCodecCanonical(envelope)
	if err != nil || !bytes.Equal(a, b) {
		return nil, fmt.Errorf("noncanonical state envelope")
	}
	return state, nil
}

func stateCodecCommand(args []string) error {
	if len(args) != 1 || (args[0] != "encode" && args[0] != "decode") {
		return fmt.Errorf("usage: state-codec encode|decode")
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, stateCodecMax+1))
	if err != nil {
		return err
	}
	value, err := stateCodecParse(raw)
	if err != nil {
		return err
	}
	if args[0] == "encode" {
		value, err = stateCodecEncode(value)
	} else {
		value, err = stateCodecDecode(value)
	}
	if err != nil {
		return err
	}
	result, err := stateCodecCanonical(value)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(result)
	return err
}
