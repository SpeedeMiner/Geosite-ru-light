package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
)

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func sha256File(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return sha256Hex(raw), nil
}

func sha256CanonicalJSON(v any) string {
	raw, err := canonicalJSON(v)
	if err != nil {
		return ""
	}
	return sha256Hex(raw)
}
