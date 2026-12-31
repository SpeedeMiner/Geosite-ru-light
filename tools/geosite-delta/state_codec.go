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
	return canonicalJSONLine(value)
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
	if len(args) == 0 {
		return fmt.Errorf("usage: state-codec encode|decode|compare|convert|verify-roundtrip ...")
	}
	switch args[0] {
	case "encode", "decode":
		if len(args) != 1 {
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
	case "compare":
		if len(args) != 2 {
			return fmt.Errorf("usage: state-codec compare <state.json>")
		}
		raw, err := stateCodecReadFile(args[1])
		if err != nil {
			return err
		}
		state, err := stateReadLogical(raw)
		if err != nil {
			return err
		}
		env, err := stateCodecEncode(state)
		if err != nil {
			return err
		}
		envRaw, err := stateCodecCanonical(env)
		if err != nil {
			return err
		}
		envParsed, err := stateCodecParse(envRaw)
		if err != nil {
			return err
		}
		restored, err := stateCodecDecode(envParsed)
		if err != nil {
			return err
		}
		a, err := stateCodecCanonical(state)
		if err != nil {
			return err
		}
		b, err := stateCodecCanonical(restored)
		if err != nil || !bytes.Equal(a, b) {
			return fmt.Errorf("lossless roundtrip failed")
		}
		oldBytes, _ := json.MarshalIndent(state, "", "  ")
		newBytes, _ := json.MarshalIndent(env, "", "  ")
		domains, _ := state["domains"].(map[string]any)
		snaps, _ := env["core_snapshots"].(map[string]any)
		summary := map[string]any{
			"domains":               len(domains),
			"original_bytes":        len(oldBytes) + 1,
			"encoded_bytes":         len(newBytes) + 1,
			"saved_bytes":           len(oldBytes) - len(newBytes),
			"unique_core_snapshots": len(snaps),
			"logical_sha256":        fingerprintSHA(a),
			"roundtrip":             true,
			"authorization":         false,
		}
		outBytes, _ := json.Marshal(summary)
		fmt.Printf("STATE_CODEC %s\n", outBytes)
		return nil
	case "convert":
		compact := false
		expand := false
		var srcPath, outPath string
		for i := 1; i < len(args); i++ {
			switch args[i] {
			case "--compact":
				compact = true
			case "--expand":
				expand = true
			case "--output":
				if i+1 >= len(args) {
					return fmt.Errorf("--output requires a path")
				}
				i++
				outPath = args[i]
			default:
				if srcPath == "" {
					srcPath = args[i]
				} else {
					return fmt.Errorf("unexpected argument %q", args[i])
				}
			}
		}
		if srcPath == "" || outPath == "" || compact == expand {
			return fmt.Errorf("usage: state-codec convert <state.json> --compact|--expand --output <out.json>")
		}
		raw, err := stateCodecReadFile(srcPath)
		if err != nil {
			return err
		}
		state, err := stateReadLogical(raw)
		if err != nil {
			return err
		}
		ver := 1
		if n, ok := state["schema_version"].(json.Number); ok && string(n) == "2" {
			ver = 2
		}
		targetVer := ver
		if compact {
			targetVer = 3
		}
		serialized, err := stateSerializeVersion(state, targetVer)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if err != nil {
			return err
		}
		if _, err := f.Write(serialized); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		canon, err := stateCodecCanonical(state)
		if err != nil {
			return err
		}
		summary := map[string]any{
			"source_bytes":      len(raw),
			"destination_bytes": len(serialized),
			"logical_sha256":    fingerprintSHA(canon),
			"storage_version":   targetVer,
		}
		outBytes, _ := json.Marshal(summary)
		fmt.Printf("STATE_CONVERSION %s\n", outBytes)
		return nil
	case "verify-roundtrip":
		if len(args) < 3 {
			return fmt.Errorf("usage: state-codec verify-roundtrip <legacy.json> <other.json> [...]")
		}
		var baseCanon []byte
		for i, p := range args[1:] {
			raw, err := stateCodecReadFile(p)
			if err != nil {
				return err
			}
			st, err := stateReadLogical(raw)
			if err != nil {
				return err
			}
			c, err := stateCodecCanonical(st)
			if err != nil {
				return err
			}
			if i == 0 {
				baseCanon = c
			} else if !bytes.Equal(c, baseCanon) {
				return fmt.Errorf("historical logical state or promotion digest changed in %s", p)
			}
		}
		fmt.Println("STATE_READER historical conversion and promotion digest verified")
		return nil
	default:
		return fmt.Errorf("usage: state-codec encode|decode|compare|convert|verify-roundtrip ...")
	}
}

func stateCodecReadFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > stateCodecMax {
		return nil, fmt.Errorf("invalid state input")
	}
	return os.ReadFile(path)
}

func stateParseRaw(raw []byte) (map[string]any, error) {
	if len(raw) == 0 || len(raw) > stateCodecMax {
		return nil, fmt.Errorf("state bytes exceed limit")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value map[string]any
	if err := d.Decode(&value); err != nil || value == nil || d.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("invalid state document")
	}
	return value, nil
}

func stateReadLogical(raw []byte) (map[string]any, error) {
	value, err := stateParseRaw(raw)
	if err != nil {
		return nil, err
	}
	v, ok := value["schema_version"].(json.Number)
	if !ok {
		return nil, fmt.Errorf("unsupported state storage version")
	}
	switch string(v) {
	case "1", "2":
		stateNormalizeRecoveryObservations(value)
		if err := stateValidateFull(value); err != nil {
			return nil, err
		}
		return value, nil
	case "3":
		decoded, err := stateCodecDecode(value)
		if err != nil {
			return nil, err
		}
		stateNormalizeRecoveryObservations(decoded)
		if err := stateValidateFull(decoded); err != nil {
			return nil, err
		}
		return decoded, nil
	default:
		return nil, fmt.Errorf("unsupported state storage version")
	}
}

func stateConfiguredStorage(state map[string]any) (int, error) {
	mode := os.Getenv("GEOSITE_STATE_STORAGE")
	if mode == "" {
		mode = "expanded"
	}
	if mode != "expanded" && mode != "compact" {
		return 0, fmt.Errorf("GEOSITE_STATE_STORAGE must be expanded or compact")
	}
	if mode == "compact" && state["schema_version"] == json.Number("2") {
		return 3, nil
	}
	if state["schema_version"] == json.Number("2") {
		return 2, nil
	}
	return 1, nil
}

func stateSerializeVersion(state map[string]any, version int) ([]byte, error) {
	if err := stateValidateFull(state); err != nil {
		return nil, err
	}
	stored := state
	if version == 3 {
		var err error
		stored, err = stateCodecEncode(state)
		if err != nil {
			return nil, err
		}
	}
	raw, err := json.MarshalIndent(stored, "", "  ")
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	rt, err := stateReadLogical(raw)
	if err != nil {
		return nil, err
	}
	a, err := stateCodecCanonical(state)
	if err != nil {
		return nil, err
	}
	b, err := stateCodecCanonical(rt)
	if err != nil || !bytes.Equal(a, b) {
		return nil, fmt.Errorf("serialization roundtrip mismatch")
	}
	return raw, nil
}

func stateSerializeConfigured(state map[string]any) ([]byte, error) {
	ver, err := stateConfiguredStorage(state)
	if err != nil {
		return nil, err
	}
	return stateSerializeVersion(state, ver)
}
