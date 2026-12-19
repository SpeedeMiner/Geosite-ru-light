package main

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

const (
	journalMainRef           = "refs/heads/main"
	journalStateRef          = "refs/heads/automation/domain-verification-state"
	journalActiveRef         = "refs/heads/automation/promotion-active"
	journalTransactionPrefix = "refs/heads/automation/promotion-transactions/"
	journalCompletedPrefix   = "refs/heads/automation/promotion-completed/"
	journalReleaseRef        = "refs/heads/release"
	journalRollingRef        = "refs/tags/latest-optimized"
)

// The Python authority layer verifies the exact initiating/recovery context,
// targets, local journal and delivery before invoking these transport modes.
// This is not a general Git command API: only the journal's fixed refs and
// three existing lease shapes are supported. No retry or sequential fallback.
func journalRemoteRefAllowed(ref string) bool {
	switch ref {
	case journalMainRef, journalStateRef, journalActiveRef, journalReleaseRef, journalRollingRef:
		return true
	}
	for _, prefix := range []string{journalTransactionPrefix, journalCompletedPrefix} {
		if strings.HasPrefix(ref, prefix) && liveSHA.MatchString(strings.TrimPrefix(ref, prefix)) {
			return true
		}
	}
	return false
}

func journalRemoteGit(git journalGit, args ...string) ([]byte, error) {
	// Same isolated credential helper and per-command deadline as the existing
	// State Git adapter. Never expose credential helper output or remote stderr.
	argv := append([]string{"-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential"}, args...)
	return git(nil, nil, 64*1024, argv...)
}

func journalRemoteError(op string, err error) error {
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return fmt.Errorf("git %s failed (%d)", op, exit.ExitCode())
	}
	return fmt.Errorf("git %s failed", op)
}

// A missing ref is only the specific ls-remote --exit-code status 2. Other
// failures (including timeout, oversized output and malformed success) are not
// a cache miss and must never unlock an unfinished transaction.
func journalRemoteRead(git journalGit, ref string) (any, error) {
	if !journalRemoteRefAllowed(ref) {
		return nil, fmt.Errorf("invalid journal remote ref")
	}
	raw, err := journalRemoteGit(git, "ls-remote", "--exit-code", "--refs", "origin", ref)
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 2 {
			return nil, nil
		}
		return nil, journalRemoteError("ls-remote", err)
	}
	sha, actual, ok := strings.Cut(strings.TrimSuffix(string(raw), "\n"), "\t")
	if !ok || actual != ref || !officialOID.MatchString(sha) {
		return nil, fmt.Errorf("invalid remote ref")
	}
	return sha, nil
}

func journalRemotePhase(record map[string]any, main, state any) (string, error) {
	if err := journalDescriptor(record); err != nil {
		return "", err
	}
	for _, observed := range []any{main, state} {
		if observed != nil && !officialOID.MatchString(journalString(observed)) {
			return "", fmt.Errorf("invalid remote ref")
		}
	}
	switch {
	case main == record["base_main"] && state == record["base_state"]:
		return "PREPARED", nil
	case main == record["target_main"] && state == record["base_state"]:
		return "MAIN_COMMITTED", nil
	case main == record["target_main"] && state == record["target_state"]:
		return "BOTH_COMMITTED_UNVERIFIED", nil
	default:
		return "REF_CONFLICT", nil
	}
}

func journalRemoteRequest(mode string, q map[string]any, git journalGit) (any, error) {
	r := journalObject(q["record"])
	switch mode {
	case "remote-ref":
		if !journalExactFields(q, "ref") {
			return nil, fmt.Errorf("invalid journal remote request")
		}
		return journalRemoteRead(git, journalString(q["ref"]))
	case "remote-fetch":
		ref := journalString(q["ref"])
		if !journalExactFields(q, "ref") || !journalRemoteRefAllowed(ref) || ref == journalRollingRef {
			return nil, fmt.Errorf("invalid journal fetch ref")
		}
		if _, err := journalRemoteGit(git, "fetch", "--no-tags", "origin", ref); err != nil {
			return nil, journalRemoteError("fetch", err)
		}
		return true, nil
	case "remote-phase":
		if !journalExactFields(q, "record", "main", "state") {
			return nil, fmt.Errorf("invalid journal remote request")
		}
		return journalRemotePhase(r, q["main"], q["state"])
	case "remote-observe":
		if !journalExactFields(q, "record") {
			return nil, fmt.Errorf("invalid journal remote request")
		}
		if err := journalDescriptor(r); err != nil {
			return nil, err
		}
		main, err := journalRemoteRead(git, journalMainRef)
		if err != nil {
			return nil, err
		}
		state, err := journalRemoteRead(git, journalStateRef)
		if err != nil {
			return nil, err
		}
		return journalRemotePhase(r, main, state)
	}
	tx, commit := journalString(q["tx"]), journalString(q["commit"])
	if _, err := journalIdentity(r, tx); err != nil {
		return nil, err
	}
	if !officialOID.MatchString(commit) {
		return nil, fmt.Errorf("invalid transaction identity")
	}
	lease := func(ref, oid string) string { return "--force-with-lease=" + ref + ":" + oid }
	var args []string
	switch mode {
	case "remote-prepare":
		activate, ok := q["activate"].(bool)
		if !journalExactFields(q, "record", "tx", "commit", "activate") || !ok {
			return nil, fmt.Errorf("invalid journal prepare request")
		}
		ref := journalTransactionPrefix + tx
		if activate {
			args = []string{"push", "--atomic", lease(ref, ""), lease(journalActiveRef, ""), "origin", commit + ":" + ref, commit + ":" + journalActiveRef}
		} else {
			args = []string{"push", lease(ref, ""), "origin", commit + ":" + ref}
		}
	case "remote-apply":
		if !journalExactFields(q, "record", "tx", "commit") {
			return nil, fmt.Errorf("invalid journal apply request")
		}
		args = []string{"push", "--atomic", lease(journalMainRef, journalString(r["base_main"])), lease(journalStateRef, journalString(r["base_state"])), "origin", journalString(r["target_main"]) + ":" + journalMainRef, journalString(r["target_state"]) + ":" + journalStateRef}
	case "remote-complete":
		done := journalString(q["done"])
		if !journalExactFields(q, "record", "tx", "commit", "done") || !officialOID.MatchString(done) {
			return nil, fmt.Errorf("invalid journal completion request")
		}
		ref := journalCompletedPrefix + tx
		args = []string{"push", "--atomic", lease(ref, ""), lease(journalActiveRef, commit), "origin", done + ":" + ref, ":" + journalActiveRef}
	default:
		return nil, fmt.Errorf("invalid journal remote mode")
	}
	if _, err := journalRemoteGit(git, args...); err != nil {
		return nil, journalRemoteError("push", err)
	}
	// Success is transport acknowledgement only. The caller independently
	// reads the exact refs and immutable journal/receipt before proceeding.
	return true, nil
}
