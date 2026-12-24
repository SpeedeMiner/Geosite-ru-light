package journal

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

const (
	JournalMainRef           = "refs/heads/main"
	JournalStateRef          = "refs/heads/automation/domain-verification-state"
	JournalActiveRef         = "refs/heads/automation/promotion-active"
	JournalTransactionPrefix = "refs/heads/automation/promotion-transactions/"
	JournalCompletedPrefix   = "refs/heads/automation/promotion-completed/"
	JournalReleaseRef        = "refs/heads/release"
	JournalRollingRef        = "refs/tags/latest-optimized"
)

// The Python authority layer verifies the exact initiating/recovery context,
// targets, local journal and delivery before invoking these transport modes.
// This is not a general Git command API: only the journal's fixed refs and
// three existing lease shapes are supported. No retry or sequential fallback.
func journalRemoteRefAllowed(ref string) bool {
	switch ref {
	case JournalMainRef, JournalStateRef, JournalActiveRef, JournalReleaseRef, JournalRollingRef:
		return true
	}
	for _, prefix := range []string{JournalTransactionPrefix, JournalCompletedPrefix} {
		if strings.HasPrefix(ref, prefix) && liveSHA.MatchString(strings.TrimPrefix(ref, prefix)) {
			return true
		}
	}
	return false
}

func JournalRemoteGit(git Git, args ...string) ([]byte, error) {
	// Same isolated credential helper and per-command deadline as the existing
	// State Git adapter. Never expose credential helper output or remote stderr.
	argv := append([]string{"-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential"}, args...)
	return git(nil, nil, 64*1024, argv...)
}

func JournalRemoteError(op string, err error) error {
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return fmt.Errorf("git %s failed (%d)", op, exit.ExitCode())
	}
	return fmt.Errorf("git %s failed", op)
}

// A missing ref is only the specific ls-remote --exit-code status 2. Other
// failures (including timeout, oversized output and malformed success) are not
// a cache miss and must never unlock an unfinished transaction.
func JournalRemoteRead(git Git, ref string) (any, error) {
	if !journalRemoteRefAllowed(ref) {
		return nil, fmt.Errorf("invalid journal remote ref")
	}
	raw, err := JournalRemoteGit(git, "ls-remote", "--exit-code", "--refs", "origin", ref)
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 2 {
			return nil, nil
		}
		return nil, JournalRemoteError("ls-remote", err)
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
		if observed != nil && !officialOID.MatchString(JournalString(observed)) {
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

func journalRemoteRequest(mode string, q map[string]any, git Git) (any, error) {
	r := JournalObject(q["record"])
	switch mode {
	case "remote-ref":
		if !JournalExactFields(q, "ref") {
			return nil, fmt.Errorf("invalid journal remote request")
		}
		return JournalRemoteRead(git, JournalString(q["ref"]))
	case "remote-fetch":
		ref := JournalString(q["ref"])
		if !JournalExactFields(q, "ref") || !journalRemoteRefAllowed(ref) || ref == JournalRollingRef {
			return nil, fmt.Errorf("invalid journal fetch ref")
		}
		if _, err := JournalRemoteGit(git, "fetch", "--no-tags", "origin", ref); err != nil {
			return nil, JournalRemoteError("fetch", err)
		}
		return true, nil
	case "remote-phase":
		if !JournalExactFields(q, "record", "main", "state") {
			return nil, fmt.Errorf("invalid journal remote request")
		}
		return journalRemotePhase(r, q["main"], q["state"])
	case "remote-Observe":
		if !JournalExactFields(q, "record") {
			return nil, fmt.Errorf("invalid journal remote request")
		}
		if err := journalDescriptor(r); err != nil {
			return nil, err
		}
		main, err := JournalRemoteRead(git, JournalMainRef)
		if err != nil {
			return nil, err
		}
		state, err := JournalRemoteRead(git, JournalStateRef)
		if err != nil {
			return nil, err
		}
		return journalRemotePhase(r, main, state)
	}
	tx, commit := JournalString(q["tx"]), JournalString(q["commit"])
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
		if !JournalExactFields(q, "record", "tx", "commit", "activate") || !ok {
			return nil, fmt.Errorf("invalid journal prepare request")
		}
		ref := JournalTransactionPrefix + tx
		if activate {
			args = []string{"push", "--atomic", lease(ref, ""), lease(JournalActiveRef, ""), "origin", commit + ":" + ref, commit + ":" + JournalActiveRef}
		} else {
			args = []string{"push", lease(ref, ""), "origin", commit + ":" + ref}
		}
	case "remote-apply":
		if !JournalExactFields(q, "record", "tx", "commit") {
			return nil, fmt.Errorf("invalid journal apply request")
		}
		args = []string{"push", "--atomic", lease(JournalMainRef, JournalString(r["base_main"])), lease(JournalStateRef, JournalString(r["base_state"])), "origin", JournalString(r["target_main"]) + ":" + JournalMainRef, JournalString(r["target_state"]) + ":" + JournalStateRef}
	case "remote-complete":
		done := JournalString(q["done"])
		if !JournalExactFields(q, "record", "tx", "commit", "done") || !officialOID.MatchString(done) {
			return nil, fmt.Errorf("invalid journal completion request")
		}
		ref := JournalCompletedPrefix + tx
		args = []string{"push", "--atomic", lease(ref, ""), lease(JournalActiveRef, commit), "origin", done + ":" + ref, ":" + JournalActiveRef}
	default:
		return nil, fmt.Errorf("invalid journal remote mode")
	}
	if _, err := JournalRemoteGit(git, args...); err != nil {
		return nil, JournalRemoteError("push", err)
	}
	// Success is transport acknowledgement only. The caller independently
	// reads the exact refs and immutable journal/receipt before proceeding.
	return true, nil
}
