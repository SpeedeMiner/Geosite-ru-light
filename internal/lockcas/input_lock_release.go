package lockcas

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
)

const releaseCASURL = "https://github.com/SpeedeMiner/Geosite-ru-light/releases/download/locked-inputs-cas/"
const releaseCASMaxPack = reviewedTreeMaxBytes + 2*1024*1024

var releaseCASManifestName = regexp.MustCompile(`^lock-([0-9a-f]{64})\.json$`)
var releaseCASOutput = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]+\.(dat|txt)$`)

func releaseCASIdentity(value any, limit int64) (storeEntry, error) {
	row, _ := value.(map[string]any)
	size := lockInt(row, "size")
	sha := LockString(row, "sha256")
	if !storeFields(row, "size", "sha256") || size <= 0 || size > limit || !liveSHA.MatchString(sha) {
		return storeEntry{}, fmt.Errorf("invalid Release CAS object identity")
	}
	return storeEntry{SHA: sha, Size: size}, nil
}

// Validate both historical GC manifests and exact-lock readback manifests.
// A nil lock is only used by the writer when inspecting historical manifests.
func parseReleaseCASManifest(raw []byte, name string, lockRaw []byte, lock map[string]any) (storeEntry, error) {
	m, err := StoreJSON(raw)
	if err != nil {
		return storeEntry{}, err
	}
	var canonical bytes.Buffer
	enc := json.NewEncoder(&canonical)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		return storeEntry{}, err
	}
	match := releaseCASManifestName.FindStringSubmatch(name)
	if !storeFields(m, "schema", "lock_sha256", "sources", "tree") || lockInt(m, "schema") != 1 || match == nil || LockString(m, "lock_sha256") != match[1] || !bytes.Equal(canonical.Bytes(), raw) {
		return storeEntry{}, fmt.Errorf("invalid Release CAS manifest")
	}
	rows, ok := m["sources"].(map[string]any)
	if !ok || len(rows) == 0 || len(rows) > 64 {
		return storeEntry{}, fmt.Errorf("invalid Release CAS inventory")
	}
	var total int64
	for name, value := range rows {
		if !releaseCASOutput.MatchString(name) {
			return storeEntry{}, fmt.Errorf("invalid Release CAS output")
		}
		entry, err := releaseCASIdentity(value, liveMaxBytes)
		if err != nil {
			return storeEntry{}, err
		}
		total += entry.Size
	}
	if total > 256*1024*1024 {
		return storeEntry{}, fmt.Errorf("oversized Release CAS payload inventory")
	}
	tree, err := releaseCASIdentity(m["tree"], releaseCASMaxPack)
	if err != nil {
		return storeEntry{}, err
	}
	if lock == nil {
		return tree, nil
	}
	if err := validateStoreLock(lock); err != nil {
		return storeEntry{}, err
	}
	if match[1] != fingerprintSHA(lockRaw) {
		return storeEntry{}, fmt.Errorf("Release CAS lock mismatch")
	}
	expected := map[string]any{}
	for _, value := range lock["sources"].([]any) {
		row := value.(map[string]any)
		expected[LockString(row, "output")] = map[string]any{"size": row["size"], "sha256": row["sha256"]}
	}
	if !reflect.DeepEqual(rows, expected) {
		return storeEntry{}, fmt.Errorf("Release CAS source identity mismatch")
	}
	return tree, nil
}

func fetchReleaseCASObject(entry storeEntry, dest string, download func(string, string, int64) error) error {
	if err := download(releaseCASURL+"sha256-"+entry.SHA, dest, entry.Size); err != nil {
		var transfer liveTransferError
		if !errors.As(err, &transfer) {
			return err
		}
		reason := "network_failure"
		if transfer.status == 404 {
			reason = "http_404"
		}
		return snapshotError(entry.Source, reason, "Release CAS referenced object unavailable")
	}
	info, err := os.Lstat(dest)
	if err != nil || !info.Mode().IsRegular() {
		return snapshotError(entry.Source, "archive_invalid", "missing durable object: "+entry.SHA)
	}
	if info.Size() != entry.Size {
		return snapshotError(entry.Source, "checksum_mismatch", "durable object size mismatch: "+entry.SHA)
	}
	sha, err := liveHash(dest)
	if err != nil {
		return err
	}
	if sha != entry.SHA {
		return snapshotError(entry.Source, "checksum_mismatch", "durable object SHA-256 mismatch: "+entry.SHA)
	}
	return nil
}

func unpackReleaseCASTree(pack, stage string) error {
	file, z, err := OpenReviewedZIP(pack)
	if err != nil {
		return err
	}
	defer file.Close()
	names := map[string]bool{}
	var total uint64
	for _, f := range z.File {
		name := f.Name
		base := strings.TrimPrefix(name, storeTreePrefix+"data/")
		if names[name] || f.Flags&(1|1<<5|1<<6) != 0 || f.ExternalAttrs>>16&0170000 != 0100000 || (name != storeTreePrefix+"LICENSE" && (!strings.HasPrefix(name, storeTreePrefix+"data/") || !fingerprintDataName.MatchString(base) || base == "." || base == "..")) {
			return fmt.Errorf("invalid Release CAS tree entry")
		}
		names[name] = true
		if len(names) > 4096 || f.UncompressedSize64 > uint64(reviewedTreeMaxBytes)-total {
			return fmt.Errorf("oversized Release CAS tree")
		}
		total += f.UncompressedSize64
		target := filepath.Join(stage, name)
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		if err := unpackReleaseCASFile(f, target); err != nil {
			return err
		}
	}
	return nil
}

func unpackReleaseCASFile(f *zip.File, target string) error {
	src, err := f.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	size := int64(f.UncompressedSize64)
	n, copyErr := io.Copy(dst, io.LimitReader(src, size+1))
	closeErr := dst.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if n > size {
		return fmt.Errorf("Release CAS tree entry exceeds size")
	}
	if n != size {
		return fmt.Errorf("truncated Release CAS tree entry")
	}
	return nil
}

func restoreReviewedRelease(output string, raw []byte, download func(string, string, int64) error) error {
	absent := func() error {
		if _, err := os.Lstat(output); err == nil {
			return fmt.Errorf("Release CAS destination already exists")
		} else if !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := absent(); err != nil {
		return err
	}
	if err := ValidateInputLock(bytes.NewReader(raw)); err != nil {
		return err
	}
	lock, err := StoreJSON(raw)
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp(filepath.Dir(output), ".release-cas-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	manifestPath := filepath.Join(work, "manifest")
	if err := download(releaseCASURL+"lock-"+fingerprintSHA(raw)+".json", manifestPath, storeMaxManifest); err != nil {
		var transfer liveTransferError
		if !errors.As(err, &transfer) {
			return err
		}
		if transfer.status == 404 {
			return storeMissing("Release CAS exact-lock manifest missing")
		}
		return fmt.Errorf("Release CAS manifest transport failure")
	}
	info, err := os.Lstat(manifestPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > storeMaxManifest {
		return fmt.Errorf("invalid Release CAS manifest size")
	}
	f, err := os.Open(manifestPath)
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
		return fmt.Errorf("invalid Release CAS manifest size")
	}
	tree, err := parseReleaseCASManifest(manifestRaw, "lock-"+fingerprintSHA(raw)+".json", raw, lock)
	if err != nil {
		return err
	}
	stage := filepath.Join(work, "snapshot")
	if err := os.MkdirAll(filepath.Join(stage, "inputs"), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(stage, "geosite-inputs.lock.json"), raw, 0644); err != nil {
		return err
	}
	for _, value := range lock["sources"].([]any) {
		row := value.(map[string]any)
		entry := storeEntry{Source: LockString(row, "name"), SHA: LockString(row, "sha256"), Size: lockInt(row, "size")}
		dest := filepath.Join(stage, "inputs", LockString(row, "output"))
		if err := fetchReleaseCASObject(entry, dest, download); err != nil {
			return err
		}
		if err := screenStoreObject(dest, entry.Source); err != nil {
			return err
		}
	}
	pack := filepath.Join(work, "tree.zip")
	if err := fetchReleaseCASObject(tree, pack, download); err != nil {
		return err
	}
	if err := unpackReleaseCASTree(pack, stage); err != nil {
		return err
	}
	if err := VerifyReviewedSnapshot(stage, raw); err != nil {
		return err
	}
	root := filepath.Join(stage, "domain-list-community")
	paths, err := reviewedTreePaths(root)
	if err != nil {
		return err
	}
	for _, name := range paths {
		if err := screenStoreObject(filepath.Join(root, name), ""); err != nil {
			return err
		}
	}
	if err := absent(); err != nil {
		return err
	}
	return os.Rename(stage, output)
}

func reviewedReleaseCommand(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree restore-release DESTINATION < lock.json")
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	err = restoreReviewedRelease(args[0], raw, liveCurlLimit)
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

// The Python writer/GC retains transport and ZIP encoding, but uses the same
// manifest parser as the Go reader before admitting or deleting any assets.
func releaseCASManifestCommand(args []string) error {
	if len(args) < 1 || len(args) > 2 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree release-manifest NAME [LOCK] < manifest.json")
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, storeMaxManifest+1))
	if err != nil {
		return err
	}
	if len(raw) == 0 || len(raw) > storeMaxManifest {
		return fmt.Errorf("invalid Release CAS manifest size")
	}
	var lockRaw []byte
	var lock map[string]any
	if len(args) == 2 {
		lockRaw, err = os.ReadFile(args[1])
		if err != nil {
			return err
		}
		if err := ValidateInputLock(bytes.NewReader(lockRaw)); err != nil {
			return err
		}
		lock, err = StoreJSON(lockRaw)
		if err != nil {
			return err
		}
	}
	_, err = parseReleaseCASManifest(raw, args[0], lockRaw, lock)
	return err
}

// Verify the writer's deterministic ZIP against the reviewed tree before any
// remote writes. The same bounded extraction is used by public readback.
func verifyReleaseTreeCommand(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree verify-release-tree PACK STAGE < lock.json")
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	err = verifyReleaseTree(args[0], args[1], raw)
	if failure, ok := err.(*snapshotFailure); ok {
		if e := json.NewEncoder(os.Stdout).Encode(failure); e != nil {
			return e
		}
	}
	return err
}

func verifyReleaseTree(pack, stage string, raw []byte) error {
	if err := ValidateInputLock(bytes.NewReader(raw)); err != nil {
		return err
	}
	lock, err := StoreJSON(raw)
	if err != nil {
		return err
	}
	if err := unpackReleaseCASTree(pack, stage); err != nil {
		return err
	}
	tree := filepath.Join(stage, "domain-list-community")
	digest, err := FingerprintDataTree(tree)
	if err != nil {
		err = snapshotError("", "archive_invalid", "invalid v2fly archive tree")
	} else if digest != LockString(lock["domain_list_community"].(map[string]any), "archive_tree_sha256") {
		err = snapshotError("", "checksum_mismatch", "v2fly data archive fingerprint mismatch")
	}
	return err
}
