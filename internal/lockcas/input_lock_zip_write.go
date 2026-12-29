package lockcas

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
)

// New ZIPs have a deterministic Go encoding. Existing admitted CAS objects
// retain their original bytes and digest; snapshot identity is the exact lock
// and verified uncompressed inventory, not a particular compressor.
func encodeReviewedZIP(output string, paths map[string]string) error {
	file, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	writer := zip.NewWriter(file)
	defer writer.Close()
	names := make([]string, 0, len(paths))
	for name := range paths {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		path := paths[name]
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("not a regular file: %s", name)
		}
		source, err := os.Open(path)
		if err != nil {
			return err
		}
		header := &zip.FileHeader{Name: name, Method: zip.Deflate, ModifiedDate: 33}
		header.SetMode(0644)
		dest, err := writer.CreateHeader(header)
		if err == nil {
			_, err = io.Copy(dest, source)
		}
		closeErr := source.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	if err := writer.Close(); err != nil {
		return err
	}
	return file.Close()
}

func CreateReviewedArchive(inputs, tree, lockPath, output string, raw []byte) error {
	if _, err := os.Lstat(output); err == nil {
		return fmt.Errorf("archive destination already exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	paths, err := privateArchivePaths(inputs, tree, lockPath, raw)
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp(filepath.Dir(output), ".geosite-archive-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	pack := filepath.Join(work, "archive.zip")
	if err := encodeReviewedZIP(pack, paths); err != nil {
		return err
	}
	if err := verifyReviewedArchive(pack, filepath.Join(work, "verify"), raw); err != nil {
		return err
	}
	return os.Link(pack, output)
}

func packAndPublishRelease(snapshot string, raw []byte, gh func(...string) ([]byte, error), maintainRelease bool) error {
	paths, err := releaseArchivePaths(snapshot, raw)
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "release-cas-write-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	pack := filepath.Join(work, "tree.zip")
	if err := encodeReviewedZIP(pack, paths); err != nil {
		return err
	}
	return publishReleaseSnapshot(snapshot, pack, work, raw, gh, maintainRelease)
}

func reviewedZIPWriteCommand(mode string, args []string) error {
	if (mode == "archive-create" && len(args) != 4) || (mode == "release-pack-publish" && len(args) != 1) {
		return fmt.Errorf("invalid %s arguments", mode)
	}
	if mode == "release-pack-publish" {
		if err := requireReleaseCASWriter(os.Getenv); err != nil {
			return err
		}
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	if mode == "archive-create" {
		err = CreateReviewedArchive(args[0], args[1], args[2], args[3], raw)
	} else {
		err = packAndPublishRelease(args[0], raw, releaseCASGH, true)
	}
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
