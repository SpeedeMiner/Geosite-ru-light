package lockcas

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	storeMaxBytes    = 2 * 1024 * 1024 * 1024
	storeMaxManifest = 4 * 1024 * 1024
	storeTreePrefix  = "domain-list-community/"
)

type storeMissing string

func (e storeMissing) Error() string { return string(e) }

func storeFields(row map[string]any, fields ...string) bool {
	if len(row) != len(fields) {
		return false
	}
	for _, field := range fields {
		if _, ok := row[field]; !ok {
			return false
		}
	}
	return true
}

func StoreJSON(raw []byte) (map[string]any, error) {
	var value map[string]any
	if err := common.DecodeStrictJSON(raw, &value); err == common.ErrTrailingJSON {
		return nil, fmt.Errorf("invalid trailing JSON")
	} else if err != nil {
		return nil, err
	}
	return value, nil
}

// The private CAS admits only the reviewed schema, not arbitrary metadata.
func validateStoreLock(lock map[string]any) error {
	if !storeFields(lock, "schema", "sources", "domain_list_community") {
		return fmt.Errorf("unexpected lock fields")
	}
	rows := lock["sources"].([]any)
	var total int64
	for _, value := range rows {
		total += lockInt(value.(map[string]any), "size")
	}
	if len(rows) == 0 || len(rows) > 64 || total > 256*1024*1024 {
		return fmt.Errorf("durable lock inventory exceeds limits")
	}
	if !storeFields(lock["domain_list_community"].(map[string]any), "repository", "revision", "archive_tree_sha256") {
		return fmt.Errorf("unexpected tree lock fields")
	}
	for _, value := range rows {
		row := value.(map[string]any)
		if !storeFields(row, "name", "output", "size", "sha256", "repository", "revision", "url", "asset") {
			return fmt.Errorf("unexpected source lock fields")
		}
		if row["asset"] != nil && !storeFields(row["asset"].(map[string]any), "id", "size", "digest", "tag") {
			return fmt.Errorf("unexpected asset lock fields")
		}
	}
	return nil
}

func privateStoreDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("private non-symlink directory required: %s", path)
	}
	return nil
}

type storeEntry struct {
	Name, Source, SHA string
	Size              int64
}

func storeInventory(manifest, lock map[string]any) ([]storeEntry, error) {
	entries, ok := manifest["entries"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("invalid durable inventory")
	}
	inputs := map[string]map[string]any{}
	for _, value := range lock["sources"].([]any) {
		row := value.(map[string]any)
		name := "inputs/" + LockString(row, "output")
		inputs[name] = row
		if _, ok := entries[name]; !ok {
			return nil, snapshotError(LockString(row, "name"), "archive_invalid", "missing durable manifest entry: "+name)
		}
	}
	if _, ok := entries[storeTreePrefix+"LICENSE"]; !ok {
		return nil, fmt.Errorf("incomplete durable manifest")
	}
	if len(entries) > 4096+len(inputs) {
		return nil, fmt.Errorf("oversized durable inventory")
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	var result []storeEntry
	var dataBytes int64
	for _, name := range names {
		row, isInput := inputs[name]
		source := LockString(row, "name")
		entry, _ := entries[name].(map[string]any)
		if !storeFields(entry, "sha256", "size") {
			return nil, snapshotError(source, "archive_invalid", "invalid durable entry fields: "+name)
		}
		sha := LockString(entry, "sha256")
		number, ok := entry["size"].(json.Number)
		size, err := number.Int64()
		if !ok || err != nil || size < 0 || size > storeMaxBytes || !liveSHA.MatchString(sha) {
			return nil, snapshotError(source, "archive_invalid", "invalid durable entry identity: "+name)
		}
		if number.String() != strconv.FormatInt(size, 10) {
			return nil, fmt.Errorf("noncanonical durable manifest")
		}
		if isInput {
			if sha != LockString(row, "sha256") || size != lockInt(row, "size") {
				return nil, snapshotError(source, "checksum_mismatch", "durable manifest payload mismatch: "+name)
			}
		} else {
			base := strings.TrimPrefix(name, storeTreePrefix+"data/")
			if name != storeTreePrefix+"LICENSE" && (!strings.HasPrefix(name, storeTreePrefix+"data/") || !fingerprintDataName.MatchString(base) || base == "." || base == "..") {
				return nil, fmt.Errorf("unexpected durable entry: %s", name)
			}
			dataBytes += size
			if dataBytes > reviewedTreeMaxBytes {
				return nil, fmt.Errorf("oversized durable v2fly tree")
			}
		}
		result = append(result, storeEntry{name, source, sha, size})
	}
	return result, nil
}

// Match the existing conservative signatures, including tokens crossing a
// read boundary. Never include the matched bytes in a diagnostic.
var storeCredential = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]{0,32} )?PRIVATE KEY-----|(?:^|[^A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9]{30,255}|AKIA[A-Z0-9]{16})(?:$|[^A-Za-z0-9_])`)

func screenStoreObject(path, source string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	const chunk = 1024 * 1024
	buf := make([]byte, chunk+512)
	tail := 0
	for {
		n, err := io.ReadFull(f, buf[tail:tail+chunk])
		if n == 0 && err == io.EOF {
			return nil
		}
		if err != nil && err != io.ErrUnexpectedEOF {
			return err
		}
		block := buf[:tail+n]
		if storeCredential.Match(block) {
			return snapshotError(source, "archive_invalid", "credential signature found in reviewed archive; refusing storage")
		}
		if err == io.ErrUnexpectedEOF {
			return nil
		}
		tail = min(512, len(block))
		copy(buf, block[len(block)-tail:])
	}
}

func CopyStoreObject(sourcePath, target string, entry storeEntry) error {
	info, err := os.Lstat(sourcePath)
	if err != nil || !info.Mode().IsRegular() {
		return snapshotError(entry.Source, "archive_invalid", "missing durable object: "+entry.SHA)
	}
	if info.Size() != entry.Size {
		return snapshotError(entry.Source, "checksum_mismatch", "durable object size mismatch: "+entry.SHA)
	}
	src, err := os.Open(sourcePath)
	if err != nil {
		return err
	}
	defer src.Close()
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	dst, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(dst, h), io.LimitReader(src, entry.Size+1))
	closeErr := dst.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if n != entry.Size {
		return snapshotError(entry.Source, "checksum_mismatch", "durable object size mismatch: "+entry.SHA)
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != entry.SHA {
		return snapshotError(entry.Source, "checksum_mismatch", "durable object SHA-256 mismatch: "+entry.SHA)
	}
	return nil
}

func RestoreReviewedStore(store, output string, raw []byte) error {
	if _, err := os.Lstat(store); os.IsNotExist(err) {
		return storeMissing("durable storage directory missing")
	}
	for _, path := range []string{store, filepath.Join(store, "objects"), filepath.Join(store, "manifests")} {
		if err := privateStoreDir(path); err != nil {
			return err
		}
	}
	lockSHA := fingerprintSHA(raw)
	target := filepath.Join(store, "manifests", lockSHA+".json")
	info, err := os.Lstat(target)
	if os.IsNotExist(err) {
		return storeMissing("durable snapshot missing for reviewed lock")
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > storeMaxManifest {
		return fmt.Errorf("invalid durable manifest")
	}
	f, err := os.Open(target)
	if err != nil {
		return err
	}
	manifestRaw, err := io.ReadAll(io.LimitReader(f, storeMaxManifest+1))
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if len(manifestRaw) > storeMaxManifest {
		return fmt.Errorf("invalid durable manifest")
	}
	if err := ValidateInputLock(bytes.NewReader(raw)); err != nil {
		return err
	}
	lock, err := StoreJSON(raw)
	if err != nil {
		return err
	}
	if err := validateStoreLock(lock); err != nil {
		return err
	}
	manifest, err := StoreJSON(manifestRaw)
	if err != nil {
		return err
	}
	if !storeFields(manifest, "schema", "lock_sha256", "lock", "entries") || lockInt(manifest, "schema") != 1 || LockString(manifest, "lock_sha256") != lockSHA || !reflect.DeepEqual(manifest["lock"], lock) {
		return fmt.Errorf("durable manifest lock mismatch")
	}
	var canonical bytes.Buffer
	enc := json.NewEncoder(&canonical)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(manifest); err != nil {
		return err
	}
	if !bytes.Equal(canonical.Bytes(), manifestRaw) {
		return fmt.Errorf("noncanonical durable manifest")
	}
	entries, err := storeInventory(manifest, lock)
	if err != nil {
		return err
	}
	if err := StoreDestinationAbsent(output); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Dir(output), ".geosite-durable-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	snapshot := filepath.Join(stage, "verified")
	if err := os.Mkdir(snapshot, 0755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(snapshot, "geosite-inputs.lock.json"), raw, 0644); err != nil {
		return err
	}
	scanned := map[string]bool{}
	for _, entry := range entries {
		dest := filepath.Join(snapshot, entry.Name)
		if err := CopyStoreObject(filepath.Join(store, "objects", entry.SHA), dest, entry); err != nil {
			return err
		}
		if !scanned[entry.SHA] {
			if err := screenStoreObject(dest, entry.Source); err != nil {
				return err
			}
			scanned[entry.SHA] = true
		}
	}
	if err := VerifyReviewedSnapshot(snapshot, raw); err != nil {
		return err
	}
	if err := StoreDestinationAbsent(output); err != nil {
		return err
	}
	return os.Rename(snapshot, output)
}

func StoreDestinationAbsent(path string) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("restore destination already exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

func reviewedStoreCommand(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree restore-store STORE DESTINATION < lock.json")
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	err = RestoreReviewedStore(args[0], args[1], raw)
	switch failure := err.(type) {
	case storeMissing:
		if e := json.NewEncoder(os.Stdout).Encode(snapshotFailure{"", "snapshot_missing", failure.Error()}); e != nil {
			return e
		}
	case *snapshotFailure:
		if e := json.NewEncoder(os.Stdout).Encode(failure); e != nil {
			return e
		}
	}
	return err
}
