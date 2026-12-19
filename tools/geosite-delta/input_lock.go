package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var lockPathPart = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
var lockAssetFile = regexp.MustCompile(`^[A-Za-z0-9_.-]+\.(dat|txt)$`)

func lockString(row map[string]any, key string) string {
	s, _ := row[key].(string)
	return s
}

func lockInt(row map[string]any, key string) int64 {
	n, ok := row[key].(json.Number)
	if !ok {
		return 0
	}
	i, err := strconv.ParseInt(string(n), 10, 64)
	if err != nil {
		return 0
	}
	return i
}

// Validate the reviewed input lock, without reserializing it. The caller uses
// the original bytes (and JSON field order) for archive identity/provenance.
func validateInputLock(r io.Reader) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if !utf8.Valid(data) {
		return fmt.Errorf("invalid UTF-8 input lock")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var lock map[string]any
	if err := decoder.Decode(&lock); err != nil {
		return fmt.Errorf("invalid input lock: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("invalid trailing input lock data")
	}
	if lockInt(lock, "schema") != 1 {
		return fmt.Errorf("unsupported input lock")
	}
	tree, _ := lock["domain_list_community"].(map[string]any)
	if lockString(tree, "repository") != "v2fly/domain-list-community" || !lockedRevision.MatchString(lockString(tree, "revision")) {
		return fmt.Errorf("invalid v2fly revision")
	}
	if tree["archive_tree_sha256"] != nil && !liveSHA.MatchString(lockString(tree, "archive_tree_sha256")) {
		return fmt.Errorf("invalid v2fly archive fingerprint")
	}
	rows, _ := lock["sources"].([]any)
	if len(rows) == 0 {
		return fmt.Errorf("empty input lock")
	}
	names, outputs := map[string]bool{}, map[string]bool{}
	for _, value := range rows {
		row, _ := value.(map[string]any)
		name, output := lockString(row, "name"), lockString(row, "output")
		if !liveName.MatchString(name) || names[name] {
			return fmt.Errorf("invalid or duplicate source")
		}
		if !lockedOutput.MatchString(output) || outputs[output] {
			return fmt.Errorf("invalid or duplicate output")
		}
		names[name], outputs[output] = true, true
		size, sha := lockInt(row, "size"), lockString(row, "sha256")
		if size <= 0 || size > liveMaxBytes || !liveSHA.MatchString(sha) {
			return fmt.Errorf("%s: invalid size or SHA-256", name)
		}
		repo, rev := lockString(row, "repository"), lockString(row, "revision")
		if !liveRepo.MatchString(repo) || !lockedRevision.MatchString(rev) {
			return fmt.Errorf("%s: invalid repository or revision", name)
		}
		u, err := url.Parse(lockString(row, "url"))
		if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("%s: invalid input URL", name)
		}
		path := u.EscapedPath()
		asset, exists := row["asset"]
		if !exists {
			return fmt.Errorf("%s: missing asset metadata", name)
		}
		if asset == nil {
			prefix := "/" + repo + "/" + rev + "/"
			if u.Host != "raw.githubusercontent.com" || !strings.HasPrefix(path, prefix) {
				return fmt.Errorf("%s: raw URL must use the locked commit", name)
			}
			for _, part := range strings.Split(strings.TrimPrefix(path, prefix), "/") {
				if !lockPathPart.MatchString(part) || part == "." || part == ".." {
					return fmt.Errorf("%s: invalid raw path", name)
				}
			}
		} else {
			metadata, _ := asset.(map[string]any)
			tag := lockString(metadata, "tag")
			if lockInt(metadata, "id") <= 0 || lockInt(metadata, "size") != size || lockString(metadata, "digest") != "sha256:"+sha || !lockPathPart.MatchString(tag) {
				return fmt.Errorf("%s: invalid release asset metadata", name)
			}
			prefix := "/" + repo + "/releases/download/" + tag + "/"
			if u.Host != "github.com" || !strings.HasPrefix(path, prefix) || !lockAssetFile.MatchString(strings.TrimPrefix(path, prefix)) {
				return fmt.Errorf("%s: invalid numbered release asset URL", name)
			}
		}
	}
	return nil
}

func inputLockCommand(args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("usage: geosite-delta lock-validate < lock.json")
	}
	return validateInputLock(os.Stdin)
}
