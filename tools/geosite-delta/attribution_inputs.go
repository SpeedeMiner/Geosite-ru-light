package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

type attributionInputIdentity struct {
	Size int64  `json:"size"`
	SHA  string `json:"sha256"`
}

// Inventory the explicit and implicit inputs of an attribution batch. A second
// observation after all ablations must match, including additions/removals of
// implicit local category files. No path or digest here authorizes policy edits.
func attributionInputs(categoryDir string, paths []string) (map[string]attributionInputIdentity, error) {
	inventory := make(map[string]attributionInputIdentity)
	add := func(path string) error {
		absolute, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		if _, ok := inventory[absolute]; ok {
			return nil
		}
		identity, err := attributionInputFile(absolute)
		if err != nil {
			return err
		}
		inventory[absolute] = identity
		return nil
	}
	for _, path := range paths {
		if err := add(path); err != nil {
			return nil, err
		}
	}
	info, err := os.Lstat(categoryDir)
	if os.IsNotExist(err) {
		return inventory, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("non-directory or symlink local categories directory: %s", categoryDir)
	}
	if err := filepath.WalkDir(categoryDir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink local category input: %s", path)
		}
		return add(path)
	}); err != nil {
		return nil, err
	}
	return inventory, nil
}

func attributionInputFile(path string) (attributionInputIdentity, error) {
	var result attributionInputIdentity
	before, err := os.Lstat(path)
	if err != nil {
		return result, err
	}
	if !before.Mode().IsRegular() {
		return result, fmt.Errorf("nonregular attribution input: %s", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return result, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return result, err
	}
	unchanged := func(info fs.FileInfo) bool {
		return info.Mode().IsRegular() && os.SameFile(before, info) && before.Size() == info.Size() && before.ModTime().Equal(info.ModTime())
	}
	changed := func() error { return fmt.Errorf("attribution input changed while hashing: %s", path) }
	if !unchanged(opened) {
		return result, changed()
	}
	h := sha256.New()
	n, err := io.Copy(h, file)
	if err != nil {
		return result, err
	}
	after, err := os.Lstat(path)
	if err != nil {
		return result, err
	}
	if n != before.Size() || !unchanged(after) {
		return result, changed()
	}
	return attributionInputIdentity{Size: n, SHA: hex.EncodeToString(h.Sum(nil))}, nil
}

func attributionInputsCommand(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: geosite-delta attribution inputs CATEGORY_DIR [PATH ...]")
	}
	inventory, err := attributionInputs(args[0], args[1:])
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(inventory)
}
