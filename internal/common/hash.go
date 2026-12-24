package common

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
)

func SHA256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func SHA256File(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return SHA256Hex(raw), nil
}

func SHA256CanonicalJSON(v any) string {
	raw, err := CanonicalJSON(v)
	if err != nil {
		return ""
	}
	return SHA256Hex(raw)
}
