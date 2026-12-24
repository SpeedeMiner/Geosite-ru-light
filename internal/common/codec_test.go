package common

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestDecodeStrictJSON(t *testing.T) {
	var value map[string]any
	if err := DecodeStrictJSON([]byte(`{"n":9007199254740993}`), &value); err != nil {
		t.Fatal(err)
	}
	if value["n"] != json.Number("9007199254740993") {
		t.Fatalf("unexpected number: %#v", value["n"])
	}
	for _, raw := range []string{`{} {}`, `{} garbage`} {
		if err := DecodeStrictJSON([]byte(raw), &value); !errors.Is(err, ErrTrailingJSON) {
			t.Errorf("%q: expected trailing error, got %v", raw, err)
		}
	}
	if err := DecodeStrictJSON([]byte(`{`), &value); err == nil {
		t.Fatal("accepted invalid JSON")
	}
}

func TestDecodeStrictJSONDisallowUnknown(t *testing.T) {
	var value struct {
		N int `json:"n"`
	}
	if err := DecodeStrictJSONDisallowUnknown([]byte(`{"n":1}`), &value); err != nil || value.N != 1 {
		t.Fatalf("valid JSON: %+v, %v", value, err)
	}
	if err := DecodeStrictJSON([]byte(`{"extra":1}`), &value); err != nil {
		t.Fatal(err)
	}
	if err := DecodeStrictJSONDisallowUnknown([]byte(`{"extra":1}`), &value); err == nil {
		t.Fatal("accepted unknown field")
	}
	if err := DecodeStrictJSONDisallowUnknown([]byte(`{"n":1} null`), &value); !errors.Is(err, ErrTrailingJSON) {
		t.Fatalf("expected trailing error, got %v", err)
	}
}
