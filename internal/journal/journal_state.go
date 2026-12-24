package journal

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const (
	JournalStatePath    = "data/domain-verification-state.json"
	JournalStateMessage = "chore: record weekly domain verification state"
	JournalStateBot     = "41898282+github-actions[bot]@users.noreply.github.com"
)

// State Git I/O is distinct from logical evidence/receipt authority. Preserve
// the exact stored bytes; the callers still validate schema and logical State.
func JournalStateRead(git Git, revision string, existing bool) ([]byte, error) {
	if !officialOID.MatchString(revision) {
		return nil, fmt.Errorf("invalid State revision")
	}
	raw, err := git(nil, nil, 4096, "ls-tree", revision, "--", JournalStatePath)
	if err != nil {
		return nil, err
	}
	entry := strings.TrimSpace(string(raw))
	if entry == "" {
		if existing {
			history, err := git(nil, nil, 128, "log", "-1", "--format=%H", revision, "--", JournalStatePath)
			if err != nil {
				return nil, err
			}
			if strings.TrimSpace(string(history)) != "" {
				return nil, fmt.Errorf("existing state branch lost historical state")
			}
		}
		return nil, nil
	}
	meta, name, ok := strings.Cut(entry, "\t")
	if !ok || name != JournalStatePath || !JournalTreeMeta.MatchString(meta) {
		return nil, fmt.Errorf("unexpected state file type")
	}
	raw, err = JournalBlob(git, revision, JournalStatePath)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("invalid State UTF-8")
	}
	return raw, nil
}

func JournalStateWrite(git Git, parent, expected string, raw []byte) (string, error) {
	if !officialOID.MatchString(parent) || !liveSHA.MatchString(expected) || len(raw) == 0 || len(raw) > JournalMaxFile || !utf8.Valid(raw) || fingerprintSHA(raw) != expected {
		return "", fmt.Errorf("invalid State bytes or identity")
	}
	commit, err := journalWriteObjectsFrom(git, map[string][]byte{JournalStatePath: raw}, []string{parent}, JournalStateMessage, parent)
	if err != nil {
		return "", err
	}
	changed, err := git(nil, nil, 4096, "diff", "--name-only", parent, commit)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(string(changed)) != JournalStatePath {
		return "", fmt.Errorf("state update changed unexpected files")
	}
	stored, err := JournalStateRead(git, commit, true)
	if err != nil {
		return "", err
	}
	if !bytes.Equal(raw, stored) {
		return "", fmt.Errorf("state commit bytes changed")
	}
	return commit, nil
}

// Verify the fetched State tip exactly as the existing planner and prepare
// paths did: no tag fetch, exact FETCH_HEAD, bot identity/message, State-only
// diff. No trust is inferred from the author alone.
func JournalStateTip(git Git, tip string) error {
	if !officialOID.MatchString(tip) {
		return fmt.Errorf("invalid State tip")
	}
	if _, err := JournalRemoteGit(git, "fetch", "--no-tags", "origin", JournalStateRef); err != nil {
		return JournalRemoteError("fetch", err)
	}
	fetched, err := git(nil, nil, 128, "rev-parse", "FETCH_HEAD")
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(fetched)) != tip {
		return fmt.Errorf("state ref changed")
	}
	author, err := git(nil, nil, 4096, "show", "-s", "--format=%ae%n%s", tip)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(author)) != JournalStateBot+"\n"+JournalStateMessage {
		return fmt.Errorf("state branch has a non-bot commit")
	}
	changed, err := git(nil, nil, 4096, "diff", "--name-only", tip+"^", tip)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(changed)) != JournalStatePath {
		return fmt.Errorf("state branch changed other files")
	}
	return nil
}

func journalStateCommand(args []string, in io.Reader, out io.Writer, git Git) error {
	if len(args) < 2 {
		return fmt.Errorf("invalid State Git command")
	}
	switch args[0] {
	case "state-read":
		if len(args) != 3 || (args[2] != "existing" && args[2] != "new") {
			return fmt.Errorf("invalid State read command")
		}
		raw, err := JournalStateRead(git, args[1], args[2] == "existing")
		if err != nil {
			return err
		}
		_, err = out.Write(raw)
		return err
	case "state-write":
		if len(args) != 3 {
			return fmt.Errorf("invalid State write command")
		}
		raw, err := io.ReadAll(io.LimitReader(in, JournalMaxFile+1))
		if err != nil {
			return err
		}
		commit, err := JournalStateWrite(git, args[1], args[2], raw)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, commit)
		return err
	case "state-tip":
		if len(args) != 2 {
			return fmt.Errorf("invalid State tip command")
		}
		return JournalStateTip(git, args[1])
	case "state-push":
		if len(args) != 2 || !officialOID.MatchString(args[1]) {
			return fmt.Errorf("invalid State push command")
		}
		// Ordinary State persistence remains a normal fast-forward push, not
		// a promotion CAS or a force push. Caller retains pre/post ref checks.
		if _, err := JournalRemoteGit(git, "push", "origin", args[1]+":"+JournalStateRef); err != nil {
			return JournalRemoteError("push", err)
		}
		return nil
	}
	return fmt.Errorf("invalid State Git command")
}
