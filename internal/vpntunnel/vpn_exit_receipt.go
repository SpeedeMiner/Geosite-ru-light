package vpntunnel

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

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
)

const vpnExitReceiptMax = 4 * 1024 * 1024

// Match the UTF-8, sorted, compact JSON used by existing exit receipts.
func vpnReceiptCanonical(v any) ([]byte, error) {
	return common.CanonicalJSONUTF8(v)
}

func vpnReceiptDecode(raw []byte) (map[string]any, error) {
	var receipt map[string]any
	if !utf8.Valid(raw) || common.DecodeStrictJSON(raw, &receipt) != nil || receipt == nil {
		return nil, fmt.Errorf("invalid exit receipt JSON")
	}
	return receipt, nil
}

func vpnReceiptVerifyCanary(receipt map[string]any, evaluate func(map[string]any) (map[string]any, error)) error {
	for _, phase := range []string{"pre", "post"} {
		row, ok := receipt[phase].(map[string]any)
		if !ok {
			return fmt.Errorf("invalid canary phase")
		}
		raw, ok := row["raw"].(map[string]any)
		if !ok {
			return fmt.Errorf("incomplete raw canary partition")
		}
		computed, err := evaluate(raw)
		if err != nil {
			return err
		}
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

func vpnReceiptRead(path string, evaluate func(map[string]any) (map[string]any, error)) (string, map[string]any, error) {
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
	if err := vpnReceiptVerifyCanary(receipt, evaluate); err != nil {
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

func vpnReceiptCommand(args []string, evaluatorForRegistry func(string) (func(map[string]any) (map[string]any, error), error)) error {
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
		evaluate, err := evaluatorForRegistry(args[2])
		if err != nil {
			return err
		}
		digest, receipt, err := vpnReceiptRead(args[1], evaluate)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"digest": digest, "receipt": receipt})
	}
	return fmt.Errorf("usage: vpn-evidence receipt-write DIR | receipt-read PATH REGISTRY (%s)", strings.Join(args, " "))
}

// ReceiptRead verifies a content-addressed receipt using the caller's canary rules.
func ReceiptRead(path string, evaluate func(map[string]any) (map[string]any, error)) (string, map[string]any, error) {
	return vpnReceiptRead(path, evaluate)
}

// ReceiptCommand runs receipt operations with an injected registry evaluator.
func ReceiptCommand(args []string, evaluatorForRegistry func(string) (func(map[string]any) (map[string]any, error), error)) error {
	return vpnReceiptCommand(args, evaluatorForRegistry)
}
