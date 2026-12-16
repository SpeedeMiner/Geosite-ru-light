package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Prepare immutable upload objects and the canonical manifest in a private
// work directory. The caller still owns ZIP encoding, checked-tree validation,
// admission, remote writes and independent public readback.
func stageReleaseCAS(snapshot, pack, work string, raw []byte) ([]string, error) {
	if err := validateInputLock(bytes.NewReader(raw)); err != nil {
		return nil, err
	}
	lock, err := storeJSON(raw)
	if err != nil {
		return nil, err
	}
	if err := validateStoreLock(lock); err != nil {
		return nil, err
	}
	rows := map[string]any{}
	seen := map[string]bool{}
	names := []string{}
	for _, value := range lock["sources"].([]any) {
		row := value.(map[string]any)
		output := lockString(row, "output")
		entry := storeEntry{source: lockString(row, "name"), sha: lockString(row, "sha256"), size: lockInt(row, "size")}
		src := filepath.Join(snapshot, "inputs", output)
		name := "sha256-" + entry.sha
		if seen[name] {
			if err := verifyStoreObject(src, entry); err != nil {
				return nil, err
			}
		} else {
			target := filepath.Join(work, name)
			if err := copyStoreObject(src, target, entry); err != nil {
				return nil, err
			}
			if err := screenStoreObject(target, entry.source); err != nil {
				return nil, err
			}
			seen[name] = true
			names = append(names, name)
		}
		rows[output] = map[string]any{"size": row["size"], "sha256": entry.sha}
	}
	info, err := os.Lstat(pack)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > releaseCASMaxPack {
		return nil, fmt.Errorf("invalid Release CAS object identity")
	}
	sha, err := liveHash(pack)
	if err != nil {
		return nil, err
	}
	treeName := "sha256-" + sha
	if !seen[treeName] {
		if err := os.Link(pack, filepath.Join(work, treeName)); err != nil {
			return nil, err
		}
		names = append(names, treeName)
	}
	lockSHA := fingerprintSHA(raw)
	name := "lock-" + lockSHA + ".json"
	var manifest bytes.Buffer
	enc := json.NewEncoder(&manifest)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(map[string]any{"schema": 1, "lock_sha256": lockSHA, "sources": rows, "tree": map[string]any{"size": info.Size(), "sha256": sha}}); err != nil {
		return nil, err
	}
	if _, err := parseReleaseCASManifest(manifest.Bytes(), name, raw, lock); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(work, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return nil, err
	}
	_, err = f.Write(manifest.Bytes())
	closeErr := f.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return append(names, name), nil
}

func releaseCASStageCommand(args []string) error {
	if len(args) != 3 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree stage-release SNAPSHOT PACK WORK < lock.json")
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	names, err := stageReleaseCAS(args[0], args[1], args[2], raw)
	if failure, ok := err.(*snapshotFailure); ok {
		if e := json.NewEncoder(os.Stdout).Encode(failure); e != nil {
			return e
		}
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(names)
}
