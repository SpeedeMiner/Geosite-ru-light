package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
)

type fingerprintConfig struct {
	Sources          []liveSource
	Python           string
	ArchivedRevision string
	ArchivedDigest   string
}

func fingerprintSHA(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

// Match the original sorted, compact, ensure_ascii=True Python JSON. The
// observation contains only string-keyed maps, strings, integers and booleans.
func fingerprintJSON(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	var result strings.Builder
	for _, r := range strings.TrimSuffix(buf.String(), "\n") {
		if r < 127 {
			result.WriteRune(r)
		} else if r <= 0xffff {
			fmt.Fprintf(&result, `\u%04x`, r)
		} else {
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&result, `\u%04x\u%04x`, hi, lo)
		}
	}
	return []byte(result.String()), nil
}

func fingerprintFile(path string) (map[string]any, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("invalid fingerprint input: %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return nil, err
	}
	after, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if n != info.Size() || after.Size() != n || !os.SameFile(info, after) {
		return nil, fmt.Errorf("input changed while hashing")
	}
	return map[string]any{"size": n, "sha256": fmt.Sprintf("%x", h.Sum(nil))}, nil
}

var fingerprintDataName = regexp.MustCompile(`^[a-zA-Z0-9_!.-]+$`)

// Same archive tree digest as geosite_input_archive.data_digest. Retain that
// Python helper until the archive/CAS consumers themselves are migrated.
func fingerprintDataTree(tree string) (string, error) {
	for _, dir := range []string{tree, filepath.Join(tree, "data")} {
		info, err := os.Lstat(dir)
		if err != nil {
			return "", err
		}
		if !info.IsDir() {
			return "", fmt.Errorf("invalid v2fly directory: %s", dir)
		}
	}
	entries, err := os.ReadDir(filepath.Join(tree, "data"))
	if err != nil {
		return "", err
	}
	if len(entries) == 0 || len(entries)+1 > 4096 {
		return "", fmt.Errorf("invalid number of v2fly files")
	}
	h := sha256.New()
	fmt.Fprint(h, "geosite-v2fly-data-v1\n")
	names := []string{"LICENSE"}
	for _, entry := range entries {
		if !fingerprintDataName.MatchString(entry.Name()) || entry.Name() == "." || entry.Name() == ".." {
			return "", fmt.Errorf("invalid v2fly filename")
		}
		names = append(names, "data/"+entry.Name())
	}
	var total int64
	for _, name := range names {
		path := filepath.Join(tree, name)
		info, err := os.Lstat(path)
		if err != nil {
			return "", err
		}
		total += info.Size()
		if !info.Mode().IsRegular() || total > 16*1024*1024 {
			return "", fmt.Errorf("invalid or oversized v2fly data")
		}
		// Bound the actual read as well as the declared file size.
		f, err := os.Open(path)
		if err != nil {
			return "", err
		}
		content, err := io.ReadAll(io.LimitReader(f, info.Size()+1))
		closeErr := f.Close()
		if err != nil {
			return "", err
		}
		if closeErr != nil {
			return "", closeErr
		}
		if int64(len(content)) != info.Size() {
			return "", fmt.Errorf("v2fly data changed while hashing")
		}
		fmt.Fprintf(h, "domain-list-community/%s\x00%d\x00%s\n", name, info.Size(), fingerprintSHA(content))
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func fingerprintObserve(config fingerprintConfig, filter, delta, mode string) (map[string]any, error) {
	if mode != "locked" && mode != "live" {
		return nil, fmt.Errorf("invalid input mode")
	}
	head, err := attributionGit("rev-parse", "HEAD")
	if err != nil {
		return nil, err
	}
	head = strings.TrimSpace(head)
	status, err := attributionGit("status", "--porcelain", "--untracked-files=no")
	if err != nil {
		return nil, err
	}
	if status != "" {
		return nil, fmt.Errorf("tracked build files changed")
	}
	inventory := map[string]any{}
	for _, source := range config.Sources {
		if _, exists := inventory[source.Name]; exists {
			return nil, fmt.Errorf("duplicate source name")
		}
		identity, err := fingerprintFile(source.Output)
		if err != nil {
			return nil, err
		}
		identity["tier"] = source.Tier
		identity["url_sha256"] = fingerprintSHA([]byte(source.URL))
		inventory[source.Name] = identity
	}
	rows, err := attributionTree(head)
	if err != nil {
		return nil, err
	}
	tree := "domain-list-community"
	revision := config.ArchivedRevision
	dataHash, err := fingerprintDataTree(tree)
	if err != nil {
		return nil, err
	}
	_, gitErr := os.Stat(filepath.Join(tree, ".git"))
	if mode == "locked" && os.IsNotExist(gitErr) {
		if !attributionOID.MatchString(revision) || config.ArchivedDigest != dataHash {
			return nil, fmt.Errorf("v2fly data archive fingerprint mismatch")
		}
	} else {
		if gitErr != nil {
			return nil, gitErr
		}
		if revision != "" || config.ArchivedDigest != "" {
			return nil, fmt.Errorf("archived revision supplied for Git checkout")
		}
		revision, err = attributionGit("-C", tree, "rev-parse", "HEAD")
		if err != nil {
			return nil, err
		}
		revision = strings.TrimSpace(revision)
	}
	policy := map[string]any{}
	for key, fallback := range map[string]string{"RU_APPROVED_MANIFEST": "data/v11-approved-effective-ru.txt", "LOCAL_RU_INPUT_FILE": "local/ru.txt", "LOCAL_BLOCK_INPUT_FILE": "local/block.txt"} {
		path, ok := os.LookupEnv(key)
		if !ok {
			path = fallback
		}
		identity, err := fingerprintFile(path)
		if err != nil {
			return nil, err
		}
		policy[key] = identity
	}
	filterIdentity, err := fingerprintFile(filter)
	if err != nil {
		return nil, err
	}
	deltaIdentity, err := fingerprintFile(delta)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	goEnv, err := exec.CommandContext(ctx, "go", "env", "-json", "GOVERSION", "GOOS", "GOARCH", "CGO_ENABLED", "GOFLAGS", "GOTOOLCHAIN", "GOWORK").Output()
	if err != nil {
		return nil, err
	}
	inputs := map[string]any{"schema": 1, "scope": "preprojection_dat_observation", "mode": mode, "tracked_projection": attributionProjection(rows), "v2fly_revision": revision, "v2fly_data_sha256": dataHash, "sources": inventory, "policy": policy, "minimum_ru": os.Getenv("MIN_RU_RULES"), "filter": filterIdentity, "comparator": deltaIdentity, "python": config.Python, "go": string(goEnv)}
	raw, err := fingerprintJSON(inputs)
	if err != nil {
		return nil, err
	}
	return map[string]any{"schema": 1, "commit": head, "fingerprint": fingerprintSHA(raw), "inputs": inputs, "authorization": false}, nil
}

func fingerprintCommand(args []string) error {
	if len(args) != 4 {
		return fmt.Errorf("usage: geosite-delta fingerprint FILTER DELTA MODE OUTPUT < config.json")
	}
	var config fingerprintConfig
	if err := json.NewDecoder(os.Stdin).Decode(&config); err != nil {
		return err
	}
	result, err := fingerprintObserve(config, args[0], args[1], args[2])
	if err != nil {
		return err
	}
	raw, err := fingerprintJSON(result)
	if err != nil {
		return err
	}
	var pretty bytes.Buffer
	if err = json.Indent(&pretty, raw, "", "  "); err != nil {
		return err
	}
	if err = os.WriteFile(args[3], append(pretty.Bytes(), '\n'), 0644); err != nil {
		return err
	}
	fmt.Println("Observed DAT-input fingerprint:", result["fingerprint"])
	return nil
}
