package journal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
)

func init() {
	SetDeps(Deps{
		StateCodecCanonical: common.CanonicalJSONLine,
		StateCodecParse:     testStateCodecParse,
		StateCodecDecode:    testStateCodecDecode,
		ReadParkingRegistry: testReadParkingRegistry,
		RegistrationPSLSuffix: func(host string) (string, error) {
			if strings.HasSuffix(host, ".net") {
				return "net", nil
			}
			return "", fmt.Errorf("unknown public suffix")
		},
	})
}

func testStateCodecParse(raw []byte) (map[string]any, error) {
	if len(raw) == 0 || len(raw) > stateCodecMax {
		return nil, fmt.Errorf("state bytes exceed limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value map[string]any
	if err := decoder.Decode(&value); err != nil || value == nil || decoder.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("invalid state document")
	}
	canonical, err := common.CanonicalJSONLine(value)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, fmt.Errorf("noncanonical state JSON")
	}
	return value, nil
}
func testStateCodecDecode(value map[string]any) (map[string]any, error) {
	body, ok := value["state"].(map[string]any)
	objects, objectsOK := value["core_snapshots"].(map[string]any)
	if !ok || !objectsOK {
		return nil, fmt.Errorf("invalid state envelope")
	}
	var walk func(any) any
	walk = func(node any) any {
		switch item := node.(type) {
		case map[string]any:
			if len(item) == 1 {
				if ref, ok := item["$core_snapshot_sha256"].(string); ok {
					return objects[ref]
				}
			}
			out := make(map[string]any, len(item))
			for key, child := range item {
				out[key] = walk(child)
			}
			return out
		case []any:
			out := make([]any, len(item))
			for i, child := range item {
				out[i] = walk(child)
			}
			return out
		default:
			return node
		}
	}
	return walk(body).(map[string]any), nil
}
func stateCodecEncode(state map[string]any) (map[string]any, error) {
	objects := map[string]any{}
	var walk func(any) any
	walk = func(value any) any {
		switch item := value.(type) {
		case map[string]any:
			out := make(map[string]any, len(item))
			for key, child := range item {
				if key == "core_snapshot" {
					raw, _ := common.CanonicalJSONLine(child)
					digest := common.SHA256Hex(raw)
					objects[digest] = child
					out[key] = map[string]any{"$core_snapshot_sha256": digest}
				} else {
					out[key] = walk(child)
				}
			}
			return out
		case []any:
			out := make([]any, len(item))
			for i, child := range item {
				out[i] = walk(child)
			}
			return out
		default:
			return value
		}
	}
	raw, _ := common.CanonicalJSONLine(state)
	return map[string]any{"schema_version": json.Number("3"), "encoding": "core-snapshot-sha256-v1", "logical_sha256": common.SHA256Hex(raw), "state": walk(state), "core_snapshots": objects}, nil
}
func codecFixture(t *testing.T) map[string]any {
	t.Helper()
	raw := []byte(`{"domains":{"a.example":{"core_snapshot":{"n":9007199254740993,"u":"\u0410\ud83d\ude00","x":1e-07},"extra":[null,true,1.0,-0.0]},"b.example":{"core_snapshot":{"n":9007199254740993,"u":"\u0410\ud83d\ude00","x":1e-07}}},"schema_version":2}` + "\n")
	state, err := stateCodecParse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return state
}
func testReadParkingRegistry(path string) (*ParkingRegistry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var registry ParkingRegistry
	if err := common.DecodeStrictJSON(raw, &registry); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	registry.Digest = hex.EncodeToString(sum[:])
	return &registry, nil
}
