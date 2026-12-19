package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"
)

var attributionOID = regexp.MustCompile(`^[0-9a-f]{40}$`)
var auditMarkdown = regexp.MustCompile(`^docs/audit/[A-Za-z0-9_.-]+\.md$`)

func attributionGit(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "git", args...).Output()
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

// Go strings sort by bytes, including non-UTF-8 Git path names.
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

func attributionScope(base, head string, force bool) (map[string]any, error) {
	before, err := attributionTree(base)
	if err != nil {
		return nil, err
	}
	after, err := attributionTree(head)
	if err != nil {
		return nil, err
	}
	changed := make(map[string]bool)
	for name, info := range before {
		if after[name] != info {
			changed[name] = true
		}
	}
	for name, info := range after {
		if before[name] != info {
			changed[name] = true
		}
	}
	oldHash, newHash := attributionProjection(before), attributionProjection(after)
	eligible := len(changed) > 0 && oldHash == newHash
	for name := range changed {
		for _, rows := range []map[string]string{before, after} {
			if info, exists := rows[name]; exists && !auditOnly(name, info) {
				eligible = false
			}
		}
	}
	skip := eligible && !force
	reason := "full_audit"
	if skip {
		reason = "audit_markdown_only"
	} else if force {
		reason = "forced"
	}
	return map[string]any{"schema": 1, "mode": "scope", "base": base, "head": head,
		"base_projection": oldHash, "head_projection": newHash, "changed_paths": len(changed),
		"forced": force, "required": !skip, "reason": reason}, nil
}

func attributionCommand(args []string) error {
	if len(args) > 0 && args[0] == "audit" {
		return attributionAuditCommand(args[1:])
	}
	if len(args) > 0 && args[0] == "arpa" {
		return arpaInventory(args[1:])
	}
	if len(args) == 2 && args[0] == "batch" {
		return attributionBatchCommand(args[1])
	}
	if len(args) == 3 && args[0] == "row" {
		return attributionRowCommand(args[1], args[2])
	}
	if len(args) == 2 && args[0] == "placeholders" {
		return attributionPlaceholders(args[1])
	}
	if len(args) == 6 && args[0] == "stage" {
		return attributionStage(args[1], args[2], args[3], args[4], args[5])
	}
	if len(args) > 0 && args[0] == "inputs" {
		return attributionInputsCommand(args[1:])
	}
	if len(args) == 2 && args[0] == "projection" {
		rows, err := attributionTree(args[1])
		if err != nil {
			return err
		}
		fmt.Println(attributionProjection(rows))
		return nil
	}
	if len(args) < 2 || len(args) > 3 || args[0] != "scope" || (len(args) == 3 && args[2] != "--force") {
		return fmt.Errorf("usage: geosite-delta attribution scope OUTPUT [--force] | attribution projection COMMIT")
	}
	head, err := attributionGit("rev-parse", "HEAD")
	if err != nil {
		return err
	}
	head = strings.TrimSpace(head)
	parents, err := attributionGit("rev-list", "--parents", "-n", "1", head)
	if err != nil {
		return err
	}
	fields := strings.Fields(parents)
	if len(fields) != 3 || fields[0] != head {
		return fmt.Errorf("expected PR merge commit with two parents")
	}
	result, err := attributionScope(fields[1], head, len(args) == 3)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	if err = os.WriteFile(args[1], append(data, '\n'), 0644); err != nil {
		return err
	}
	if ghOut := os.Getenv("GITHUB_OUTPUT"); ghOut != "" {
		out, err := os.OpenFile(ghOut, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
		if err != nil {
			return err
		}
		_, writeErr := fmt.Fprintf(out, "required=%t\n", result["required"])
		closeErr := out.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	fmt.Println("Source attribution scope:", result["reason"])
	return nil
}
