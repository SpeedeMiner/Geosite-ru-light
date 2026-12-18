package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const vpnExitReceiptMax = 4 * 1024 * 1024

// Match the UTF-8, sorted, compact JSON used by existing exit receipts.
// encoding/json always escapes U+2028 and U+2029, even with HTML escaping off.
func vpnReceiptCanonical(v any) ([]byte, error) {
	var buf bytes.Buffer
	e := json.NewEncoder(&buf)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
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

func vpnReceiptDecode(raw []byte) (map[string]any, error) {
	var receipt map[string]any
	if !utf8.Valid(raw) || ctDecode(bytes.NewReader(raw), &receipt) != nil || receipt == nil {
		return nil, fmt.Errorf("invalid exit receipt JSON")
	}
	return receipt, nil
}

func vpnReceiptVerifyCanary(receipt map[string]any, registry *parkingRegistry) error {
	for _, phase := range []string{"pre", "post"} {
		row, ok := receipt[phase].(map[string]any)
		if !ok {
			return fmt.Errorf("invalid canary phase")
		}
		raw, ok := row["raw"].(map[string]any)
		if !ok || len(raw) != len(vpnCanaryHosts) {
			return fmt.Errorf("incomplete raw canary partition")
		}
		controls := make(map[string]vpnClassificationInput, len(vpnCanaryHosts))
		for _, host := range vpnCanaryHosts {
			obs, ok := raw[host].(map[string]any)
			if !ok || obs["host"] != host {
				return fmt.Errorf("incomplete raw canary partition")
			}
			controls[host] = registry.annotate(vpnClassificationInput{Evidence: obs})
		}
		computed := vpnCanaryEvaluate(controls)
		supplied := map[string]any{"status": row["status"], "passed": row["passed"], "controls": row["controls"]}
		want, err := vpnReceiptCanonical(computed)
		if err != nil {
			return err
		}
		got, err := vpnReceiptCanonical(supplied)
		if err != nil || !bytes.Equal(got, want) {
			return fmt.Errorf("canary summary differs from raw evidence")
		}
		if computed["status"] != "HEALTHY" {
			return fmt.Errorf("VPN_EXIT_DEGRADED")
		}
	}
	return nil
}

func vpnReceiptRead(path string, registry *parkingRegistry) (string, map[string]any, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > vpnExitReceiptMax {
		return "", nil, fmt.Errorf("invalid exit receipt file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, vpnExitReceiptMax+1))
	if err != nil || len(raw) > vpnExitReceiptMax {
		return "", nil, fmt.Errorf("exit receipt exceeds size limit")
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	if filepath.Base(path) != "vpn-exit-"+digest+".json" {
		return "", nil, fmt.Errorf("exit receipt digest mismatch")
	}
	receipt, err := vpnReceiptDecode(raw)
	if err != nil {
		return "", nil, err
	}
	canonical, err := vpnReceiptCanonical(receipt)
	if err != nil || !bytes.Equal(raw, canonical) {
		return "", nil, fmt.Errorf("noncanonical exit receipt")
	}
	if err := vpnReceiptVerifyCanary(receipt, registry); err != nil {
		return "", nil, err
	}
	return digest, receipt, nil
}

// The producer seals the same bytes that the reader verifies. Creation is
// exclusive so an existing content-addressed receipt cannot be replaced.
func vpnReceiptWrite(dir string, raw []byte) (string, error) {
	receipt, err := vpnReceiptDecode(raw)
	if err != nil {
		return "", err
	}
	canonical, err := vpnReceiptCanonical(receipt)
	if err != nil || len(canonical) > vpnExitReceiptMax {
		return "", fmt.Errorf("exit receipt exceeds size limit")
	}
	sum := sha256.Sum256(canonical)
	digest := hex.EncodeToString(sum[:])
	path := filepath.Join(dir, "vpn-exit-"+digest+".json")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	_, err = f.Write(canonical)
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		_ = os.Remove(path)
		if err != nil {
			return "", err
		}
		return "", closeErr
	}
	return digest, nil
}

func vpnReceiptCommand(args []string) error {
	if len(args) == 2 && args[0] == "receipt-write" {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 6*vpnExitReceiptMax+1))
		if err != nil || len(raw) > 6*vpnExitReceiptMax {
			return fmt.Errorf("invalid exit receipt input size")
		}
		digest, err := vpnReceiptWrite(args[1], raw)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(digest)
	}
	if len(args) == 3 && args[0] == "receipt-read" {
		registry, err := readParkingRegistry(args[2])
		if err != nil {
			return err
		}
		digest, receipt, err := vpnReceiptRead(args[1], registry)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"digest": digest, "receipt": receipt})
	}
	return fmt.Errorf("usage: vpn-evidence receipt-write DIR | receipt-read PATH REGISTRY (%s)", strings.Join(args, " "))
}
