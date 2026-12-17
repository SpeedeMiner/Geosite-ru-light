package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Keep the exact zipfile/zlib encoding until a replacement proves byte parity.
// Go owns admission, the private workspace, validation and publication.
func encodeReviewedZIP(output, python string, paths map[string]string) error {
	const codec = `import json, pathlib, shutil, stat, sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    for name, value in sorted(json.load(sys.stdin).items()):
        path = pathlib.Path(value)
        if not path.is_file() or path.is_symlink():
            sys.exit("not a regular file: " + name)
        info = zipfile.ZipInfo(name)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.create_system = 3
        info.external_attr = (stat.S_IFREG | 0o644) << 16
        with path.open("rb") as source, z.open(info, "w") as dest:
            shutil.copyfileobj(source, dest)
`
	raw, err := json.Marshal(paths)
	if err != nil {
		return err
	}
	cmd := exec.Command(python, "-c", codec, output)
	cmd.Stdin = bytes.NewReader(raw)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ZIP encoding: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func createReviewedArchive(inputs, tree, lockPath, output, python string, raw []byte) error {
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
	if err := encodeReviewedZIP(pack, python, paths); err != nil {
		return err
	}
	if err := verifyReviewedArchive(pack, filepath.Join(work, "verify"), raw); err != nil {
		return err
	}
	return os.Link(pack, output)
}

func packAndPublishRelease(snapshot, python string, raw []byte) error {
	if err := requireReleaseCASWriter(os.Getenv); err != nil {
		return err
	}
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
	if err := encodeReviewedZIP(pack, python, paths); err != nil {
		return err
	}
	return publishReleaseSnapshot(snapshot, pack, work, raw)
}

func reviewedZIPWriteCommand(mode string, args []string) error {
	if (mode == "archive-create" && len(args) != 5) || (mode == "release-pack-publish" && len(args) != 2) {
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
		err = createReviewedArchive(args[0], args[1], args[2], args[3], args[4], raw)
	} else {
		err = packAndPublishRelease(args[0], args[1], raw)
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
