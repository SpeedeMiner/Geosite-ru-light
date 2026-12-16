package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func syncStoreDir(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func initReviewedStore(store string) error {
	parent, err := os.Stat(filepath.Dir(store))
	if err != nil || !parent.IsDir() {
		return fmt.Errorf("durable store parent is not provisioned")
	}
	for _, path := range []string{store, filepath.Join(store, "objects"), filepath.Join(store, "manifests")} {
		if err := os.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
			return err
		}
		if err := privateStoreDir(path); err != nil {
			return err
		}
	}
	if err := syncStoreDir(filepath.Dir(store)); err != nil {
		return err
	}
	return syncStoreDir(store)
}

func reviewedStoreSize(store string) (int64, error) {
	var total int64
	for _, folder := range []string{"objects", "manifests"} {
		files, err := os.ReadDir(filepath.Join(store, folder))
		if err != nil {
			return 0, err
		}
		for _, file := range files {
			info, err := file.Info()
			if err != nil || !info.Mode().IsRegular() {
				return 0, fmt.Errorf("invalid durable store entry")
			}
			if info.Size() > storeMaxBytes-total {
				return 0, fmt.Errorf("durable store capacity exceeded")
			}
			total += info.Size()
		}
	}
	return total, nil
}

func storeSnapshotManifest(snapshot string, raw []byte, lock map[string]any) ([]byte, []storeEntry, error) {
	if err := verifyReviewedSnapshot(snapshot, raw); err != nil {
		return nil, nil, err
	}
	entries := map[string]any{}
	for _, value := range lock["sources"].([]any) {
		row := value.(map[string]any)
		entries["inputs/"+lockString(row, "output")] = map[string]any{"size": row["size"], "sha256": row["sha256"]}
	}
	root := filepath.Join(snapshot, "domain-list-community")
	paths, err := reviewedTreePaths(root)
	if err != nil {
		return nil, nil, err
	}
	treeDigest := sha256.New()
	fmt.Fprint(treeDigest, "geosite-v2fly-data-v1\n")
	var total int64
	for _, name := range paths {
		p := filepath.Join(root, name)
		info, err := os.Lstat(p)
		if err != nil || !info.Mode().IsRegular() || info.Size() > reviewedTreeMaxBytes-total {
			return nil, nil, fmt.Errorf("invalid or oversized v2fly data")
		}
		f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return nil, nil, err
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(f, info.Size()+1))
		closeErr := f.Close()
		if err != nil {
			return nil, nil, err
		}
		if closeErr != nil {
			return nil, nil, closeErr
		}
		if n != info.Size() {
			return nil, nil, fmt.Errorf("v2fly data changed while hashing")
		}
		total += n
		sha := fmt.Sprintf("%x", h.Sum(nil))
		fmt.Fprintf(treeDigest, "domain-list-community/%s\x00%d\x00%s\n", name, n, sha)
		entries[storeTreePrefix+name] = map[string]any{"size": json.Number(fmt.Sprint(info.Size())), "sha256": sha}
	}
	if fmt.Sprintf("%x", treeDigest.Sum(nil)) != lockString(lock["domain_list_community"].(map[string]any), "archive_tree_sha256") {
		return nil, nil, snapshotError("", "checksum_mismatch", "v2fly data archive fingerprint mismatch")
	}
	manifest := map[string]any{"schema": 1, "lock_sha256": fingerprintSHA(raw), "lock": lock, "entries": entries}
	inventory, err := storeInventory(manifest, lock)
	if err != nil {
		return nil, nil, err
	}
	var canonical bytes.Buffer
	enc := json.NewEncoder(&canonical)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(manifest); err != nil {
		return nil, nil, err
	}
	if canonical.Len() > storeMaxManifest {
		return nil, nil, fmt.Errorf("durable manifest too large")
	}
	return canonical.Bytes(), inventory, nil
}

func verifyStoreObject(path string, entry storeEntry) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return snapshotError(entry.source, "archive_invalid", "missing durable object: "+entry.sha)
	}
	if info.Size() != entry.size {
		return snapshotError(entry.source, "checksum_mismatch", "durable object size mismatch: "+entry.sha)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, entry.size+1))
	if err != nil {
		return err
	}
	if n != entry.size {
		return snapshotError(entry.source, "checksum_mismatch", "durable object size mismatch: "+entry.sha)
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != entry.sha {
		return snapshotError(entry.source, "checksum_mismatch", "durable object SHA-256 mismatch: "+entry.sha)
	}
	return nil
}

// Stage on the same filesystem, fsync, then link without overwriting any pin.
// Interrupted staging files remain visible to the next capacity check.
func linkStoreFile(target string, write func(*os.File) error) error {
	f, err := os.CreateTemp(filepath.Dir(target), ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := write(f); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Link(f.Name(), target)
}

func ingestReviewedStore(snapshot, store string, raw []byte) error {
	if err := validateInputLock(bytes.NewReader(raw)); err != nil {
		return err
	}
	lock, err := storeJSON(raw)
	if err != nil {
		return err
	}
	if err := validateStoreLock(lock); err != nil {
		return err
	}
	if err := initReviewedStore(store); err != nil {
		return err
	}
	writer, err := os.OpenFile(filepath.Join(store, ".writer.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer writer.Close()
	if info, err := writer.Stat(); err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("invalid store writer lock")
	}
	if err := syscall.Flock(int(writer.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	manifest, entries, err := storeSnapshotManifest(snapshot, raw, lock)
	if err != nil {
		return err
	}
	objects := filepath.Join(store, "objects")
	target := filepath.Join(store, "manifests", fingerprintSHA(raw)+".json")
	manifestExists := false
	if info, err := os.Lstat(target); err == nil {
		if !info.Mode().IsRegular() || info.Size() != int64(len(manifest)) {
			return fmt.Errorf("durable manifest differs")
		}
		stored, err := os.ReadFile(target)
		if err != nil || !bytes.Equal(stored, manifest) {
			return fmt.Errorf("durable manifest differs")
		}
		manifestExists = true
	} else if !os.IsNotExist(err) {
		return err
	}
	pending := map[string]storeEntry{}
	var growth int64
	for _, entry := range entries {
		path := filepath.Join(objects, entry.sha)
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			if _, ok := pending[entry.sha]; !ok {
				growth += entry.size
			}
			pending[entry.sha] = entry
		} else if err != nil {
			return err
		} else if err := verifyStoreObject(path, entry); err != nil {
			return err
		}
	}
	if !manifestExists {
		growth += int64(len(manifest))
	}
	size, err := reviewedStoreSize(store)
	if err != nil {
		return err
	}
	if growth > storeMaxBytes-size {
		return fmt.Errorf("durable store capacity exceeded")
	}
	scanned := map[string]bool{}
	for _, entry := range entries {
		if !scanned[entry.sha] {
			if err := screenStoreObject(filepath.Join(snapshot, entry.name), entry.source); err != nil {
				return err
			}
			scanned[entry.sha] = true
		}
	}
	// The archive adapter supplies a private, independently verified snapshot.
	// Recheck staged object bytes before installing and publish the manifest last.
	for _, entry := range entries {
		if _, ok := pending[entry.sha]; !ok {
			continue
		}
		if err := linkStoreFile(filepath.Join(objects, entry.sha), func(f *os.File) error {
			src, err := os.Open(filepath.Join(snapshot, entry.name))
			if err != nil {
				return err
			}
			defer src.Close()
			if _, err := io.Copy(f, io.LimitReader(src, entry.size+1)); err != nil {
				return err
			}
			if err := verifyStoreObject(f.Name(), entry); err != nil {
				return err
			}
			return screenStoreObject(f.Name(), entry.source)
		}); err != nil {
			return err
		}
		delete(pending, entry.sha)
	}
	if err := syncStoreDir(objects); err != nil {
		return err
	}
	if !manifestExists {
		if err := linkStoreFile(target, func(f *os.File) error {
			_, err := f.Write(manifest)
			return err
		}); err != nil {
			return err
		}
	}
	if err := syncStoreDir(filepath.Dir(target)); err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "geosite-ingest-readback-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	return restoreReviewedStore(store, filepath.Join(work, "readback"), raw)
}

func reviewedStoreIngestCommand(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree ingest-store SNAPSHOT STORE < lock.json")
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	err = ingestReviewedStore(args[0], args[1], raw)
	if failure, ok := err.(*snapshotFailure); ok {
		if e := json.NewEncoder(os.Stdout).Encode(failure); e != nil {
			return e
		}
	}
	return err
}
