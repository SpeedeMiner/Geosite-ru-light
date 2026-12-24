package lockcas

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
	"io"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const liveMaxBytes = 128 * 1024 * 1024

type liveSource struct {
	Name, URL, Output, Repository, Revision, SHA256 string
	Tier                                            int
}

type liveTransferError struct{ exit, status int }

func (e liveTransferError) Error() string {
	return fmt.Sprintf("curl exit=%d HTTP=%d", e.exit, e.status)
}

var liveSHA = regexp.MustCompile(`^[a-f0-9]{64}$`)

var liveRepo = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

var liveName = regexp.MustCompile(`^[a-z0-9-]+$`)

func liveCurlLimit(url, dest string, maxBytes int64) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "curl", "-q", "-fsSL", "--connect-timeout", "15", "--max-time", "120", "--retry", "2", "--retry-delay", "2", "--retry-max-time", "160", "--retry-all-errors", "--max-filesize", strconv.FormatInt(maxBytes, 10), "-o", dest, "--proto", "=https", "--proto-redir", "=https", "-w", "%{http_code}", "--", url).Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			status := 0
			if len(out) >= 3 {
				status, _ = strconv.Atoi(string(out[len(out)-3:]))
			}
			return liveTransferError{exit.ExitCode(), status}
		}
		return err
	}
	info, err := os.Stat(dest)
	if err != nil {
		return err
	}
	if info.Size() == 0 {
		return fmt.Errorf("empty response")
	}
	return nil
}

func livePublicStatus(repo string) int {
	return livePublicAPIStatus("repos/" + repo)
}

func livePublicAPIStatus(path string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "curl", "-q", "-sS", "--proto", "=https", "--connect-timeout", "5", "--max-time", "10", "-o", os.DevNull, "-w", "%{http_code}", "--", "https://api.github.com/"+path).Output()
	if err != nil || len(out) != 3 {
		return 0
	}
	n, _ := strconv.Atoi(string(out))
	return n
}

func liveFailureReason(err error, repo string, probe func(string) int) string {
	var transfer liveTransferError
	if errors.As(err, &transfer) {
		if transfer.status == 404 {
			if liveRepo.MatchString(repo) && probe(repo) == 404 {
				return "upstream_unavailable"
			}
			return "http_404"
		}
		if transfer.status == 0 {
			return "network_failure"
		}
		return "http_failure"
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "mismatch") && (strings.Contains(msg, "sha") || strings.Contains(msg, "bytes") || strings.Contains(msg, "size") || strings.Contains(msg, "fingerprint")) {
		return "checksum_mismatch"
	}
	if errors.Is(err, os.ErrNotExist) || strings.Contains(msg, "missing") {
		return "snapshot_missing"
	}
	var pathErr *os.PathError
	var execErr *exec.Error
	if errors.As(err, &pathErr) || errors.As(err, &execErr) {
		return "network_failure"
	}
	return "archive_invalid"
}

func liveHash(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > liveMaxBytes {
		return "", fmt.Errorf("empty or oversized response")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > liveMaxBytes {
		return "", fmt.Errorf("empty or oversized response")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, liveMaxBytes+1))
	if err != nil {
		return "", err
	}
	if n != info.Size() {
		return "", fmt.Errorf("input size mismatch")
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func liveCopy(source, dest string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dest)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, io.LimitReader(in, liveMaxBytes+1))
	closeErr := out.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func liveAppend(path, value string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0666)
	if err != nil {
		return err
	}
	_, err = f.WriteString(value)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func liveOutputPath(value string) string {
	prefix := ""
	if strings.HasPrefix(value, "/") {
		prefix = "/"
		if strings.HasPrefix(value, "//") && !strings.HasPrefix(value, "///") {
			prefix = "//"
		}
	}
	var parts []string
	for _, part := range strings.Split(value, "/") {
		if part != "" && part != "." {
			parts = append(parts, part)
		}
	}
	result := prefix + strings.Join(parts, "/")
	if result == "" {
		return "."
	}
	return result
}

func configuredSources(lookup func(string) (string, bool)) ([]liveSource, error) {
	pairs := []struct {
		name, url, output string
		tier              int
	}{
		{"runetfreedom", "GEOSITE_URL", "INPUT_FILE", 1},
		{"hydra", "HYDRA_GEOSITE_URL", "HYDRA_INPUT_FILE", 1},
		{"grimbird", "GRIMBIRD_GEOSITE_URL", "GRIMBIRD_INPUT_FILE", 2},
		{"mvrvntn", "MVR_GEOSITE_URL", "MVR_INPUT_FILE", 2},
		{"yularzhi", "YULARZHI_GEOSITE_URL", "YULARZHI_INPUT_FILE", 2},
		{"kirill", "KIRILL_GEOSITE_URL", "KIRILL_INPUT_FILE", 2},
		{"davoyan", "DAVOYAN_LEGACY_URL", "DAVOYAN_LEGACY_INPUT_FILE", 2},
		{"w1zardz", "W1ZARDZ_RU_DIRECT_URL", "W1ZARDZ_RU_DIRECT_INPUT_FILE", 2},
		{"kyoresuas", "KYORESUAS_RU_STANDARD_URL", "KYORESUAS_RU_STANDARD_INPUT_FILE", 2},
	}
	result := make([]liveSource, 0, len(pairs))
	for _, pair := range pairs {
		url, ok := lookup(pair.url)
		if !ok {
			return nil, fmt.Errorf("missing source environment variable %s", pair.url)
		}
		output, ok := lookup(pair.output)
		if !ok {
			return nil, fmt.Errorf("missing source environment variable %s", pair.output)
		}
		result = append(result, liveSource{Name: pair.name, URL: url, Output: output, Tier: pair.tier})
	}
	return result, nil
}

var attributionOID = regexp.MustCompile(`^[0-9a-f]{40}$`)

var auditMarkdown = regexp.MustCompile(`^docs/audit/[A-Za-z0-9_.-]+\.md$`)

func attributionGit(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := common.RunCommandContext(ctx, "", nil, nil, "git", args...)
	if err != nil {
		return "", fmt.Errorf("git %s: %w", args[0], err)
	}
	return string(out), nil
}

func attributionTree(commit string) (map[string]string, error) {
	if !attributionOID.MatchString(commit) {
		return nil, fmt.Errorf("invalid commit identity")
	}
	raw, err := attributionGit("ls-tree", "-r", "-z", commit)
	if err != nil {
		return nil, err
	}
	rows := make(map[string]string)
	for _, line := range strings.Split(raw, "\x00") {
		if line == "" {
			continue
		}
		info, name, ok := strings.Cut(line, "\t")
		if !ok || name == "" {
			return nil, fmt.Errorf("invalid tracked path")
		}
		if _, exists := rows[name]; exists {
			return nil, fmt.Errorf("duplicate tracked path")
		}
		rows[name] = info
	}
	return rows, nil
}

func auditOnly(name, info string) bool {
	return auditMarkdown.MatchString(name) && strings.HasPrefix(info, "100644 blob ")
}

func attributionProjection(rows map[string]string) string {
	names := make([]string, 0, len(rows))
	for name, info := range rows {
		if !auditOnly(name, info) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	h := sha256.New()
	h.Write([]byte("geosite-attribution-tree-v1\x00"))
	for _, name := range names {
		h.Write([]byte(rows[name] + "\t" + name + "\x00"))
	}
	return hex.EncodeToString(h.Sum(nil))
}
