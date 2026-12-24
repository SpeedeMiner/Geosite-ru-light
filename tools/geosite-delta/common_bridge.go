package main

import (
	"context"
	"encoding/json"
	"io"
	"net/netip"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
)

var errTrailingJSON = common.ErrTrailingJSON

func canonicalJSON(v any) ([]byte, error)           { return common.CanonicalJSON(v) }
func canonicalJSONLine(v any) ([]byte, error)       { return common.CanonicalJSONLine(v) }
func canonicalJSONRawLine(v any) ([]byte, error)    { return common.CanonicalJSONRawLine(v) }
func canonicalJSONUTF8(v any) ([]byte, error)       { return common.CanonicalJSONUTF8(v) }
func newStrictJSONDecoder(raw []byte) *json.Decoder { return common.NewStrictJSONDecoder(raw) }
func decodeStrictJSON(raw []byte, dst any) error    { return common.DecodeStrictJSON(raw, dst) }
func decodeStrictJSONDisallowUnknown(raw []byte, dst any) error {
	return common.DecodeStrictJSONDisallowUnknown(raw, dst)
}
func decodeStrictJSONFields(raw []byte, dst any, disallowUnknown bool) error {
	return common.DecodeStrictJSONFields(raw, dst, disallowUnknown)
}
func decodeStrictJSONReader(reader io.Reader, dst any) error {
	return common.DecodeStrictJSONReader(reader, dst)
}
func sha256Hex(raw []byte) string            { return common.SHA256Hex(raw) }
func sha256File(path string) (string, error) { return common.SHA256File(path) }
func sha256CanonicalJSON(v any) string       { return common.SHA256CanonicalJSON(v) }
func normalizeHostBase(raw string) string    { return common.NormalizeHostBase(raw) }
func isValidHostname(host string) bool       { return common.IsValidHostname(host) }
func isConfirmedDNSNotFound(err error) bool  { return common.IsConfirmedDNSNotFound(err) }
func runCommandContext(ctx context.Context, dir string, env []string, stdin []byte, name string, args ...string) ([]byte, error) {
	return common.RunCommandContext(ctx, dir, env, stdin, name, args...)
}
func runGit(ctx context.Context, dir string, env []string, stdin []byte, args ...string) (string, error) {
	return common.RunGit(ctx, dir, env, stdin, args...)
}
func runGHAPI(ctx context.Context, endpoint string) ([]byte, error) {
	return common.RunGHAPI(ctx, endpoint)
}

func fingerprintSHA(b []byte) string        { return common.SHA256Hex(b) }
func fingerprintJSON(v any) ([]byte, error) { return common.CanonicalJSON(v) }

func publicASNIP(ip netip.Addr) bool { return common.PublicASNIP(ip) }

var nonPublicASNPrefixes = common.NonPublicASNPrefixes
