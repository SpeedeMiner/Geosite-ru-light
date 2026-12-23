package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Replay uses only the copied source tree and the verified archive, not CI's
// absolute output paths or the original workspace's compiler binary.
func numberedReplayEnv(inherited []string) []string {
	blocked := strings.Fields("CATEGORY_FILE HYDRA_APPEND_FILE RU_APPROVED_MANIFEST RU_SUPPRESSED_ROOTS_REPORT OUTPUT_FILE NEW_SOURCES_REPORT_FILE INPUT_FILE HYDRA_INPUT_FILE GRIMBIRD_INPUT_FILE MVR_INPUT_FILE YULARZHI_INPUT_FILE VPNYASHA_INPUT_FILE KIRILL_INPUT_FILE DIGNE_INPUT_FILE DAVOYAN_LEGACY_INPUT_FILE LOCAL_RU_INPUT_FILE LOCAL_BLOCK_INPUT_FILE W1ZARDZ_RU_DIRECT_INPUT_FILE KYORESUAS_RU_STANDARD_INPUT_FILE MIN_RU_RULES GEOSITE_INPUT_DELTA GEOSITE_CATEGORY_DELTA GOPROXY GOSUMDB GOTOOLCHAIN GOWORK PYTHONDONTWRITEBYTECODE")
	skip := map[string]bool{}
	for _, key := range blocked {
		skip[key] = true
	}
	var env []string
	for _, value := range inherited {
		key, _, _ := strings.Cut(value, "=")
		if !skip[key] {
			env = append(env, value)
		}
	}
	return append(env, "GOPROXY=off", "GOSUMDB=off", "GOTOOLCHAIN=local", "GOWORK=off", "PYTHONDONTWRITEBYTECODE=1")
}

func numberedReplayWork(root, snapshot, work string) error {
	var err error
	if work, err = filepath.Abs(work); err != nil {
		return err
	}
	if snapshot, err = filepath.Abs(snapshot); err != nil {
		return err
	}
	if err = os.Mkdir(work, 0700); err != nil {
		return err
	}
	for _, part := range []string{"data", "local", "tools", "internal"} {
		if err = os.CopyFS(filepath.Join(work, part), os.DirFS(filepath.Join(root, part))); err != nil {
			return err
		}
	}
	for _, name := range []string{"go.mod", "go.sum"} {
		raw, e := os.ReadFile(filepath.Join(root, name))
		if e != nil {
			return e
		}
		if e = os.WriteFile(filepath.Join(work, name), raw, 0600); e != nil {
			return e
		}
	}
	if err = os.CopyFS(filepath.Join(work, "domain-list-community"), os.DirFS(filepath.Join(snapshot, "domain-list-community"))); err != nil {
		return err
	}
	env := numberedReplayEnv(os.Environ())
	run := func(extra []string, name string, args ...string) error {
		cmd := exec.Command(name, args...)
		cmd.Dir, cmd.Env = work, append(append([]string(nil), env...), extra...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		return cmd.Run()
	}
	lockRaw, err := os.ReadFile(filepath.Join(work, numberedLock))
	if err != nil {
		return err
	}
	if err = materializeReviewedExistingInDir(work, lockRaw, snapshot); err != nil {
		return err
	}
	delta := filepath.Join(work, "recovery-delta")
	if err = run(nil, "go", "build", "-mod=readonly", "-o", delta, "./tools/geosite-delta"); err != nil {
		return err
	}
	if err = run(nil, "go", "build", "-mod=readonly", "-o", "./recovery-filter", "./tools/ru-geosite-filter"); err != nil {
		return err
	}
	if err = run([]string{"GEOSITE_CATEGORY_DELTA=" + delta}, "bash", "tools/build_geosite_dat.sh", "./recovery-filter"); err != nil {
		return err
	}
	sha, err := liveHash(filepath.Join(work, numberedDAT))
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(work, numberedCheck), []byte(sha+"  "+numberedDAT+"\n"), 0600)
}

type numberedReplayFunc func(root, tmp string) (map[string]numberedPin, string, error)

func numberedArchiveReplay(root, tmp string) (map[string]numberedPin, string, error) {
	candidate, err := numberedPins(root)
	if err != nil {
		return nil, "", err
	}
	lock := filepath.Join(root, numberedLock)
	raw, err := os.ReadFile(lock)
	if err != nil {
		return nil, "", err
	}
	archive, snapshot, work := filepath.Join(tmp, "inputs.zip"), filepath.Join(tmp, "restored"), filepath.Join(tmp, "replay")
	if err = createReviewedArchive(root, filepath.Join(root, "domain-list-community"), lock, archive, raw); err != nil {
		return nil, "", err
	}
	if err = restoreReviewedArchive(archive, snapshot, raw); err != nil {
		return nil, "", err
	}
	if err = numberedReplayWork(root, snapshot, work); err != nil {
		return nil, "", err
	}
	observed, err := numberedPins(work)
	if err != nil {
		return nil, "", err
	}
	if err = numberedReplayEqual(candidate, observed); err != nil {
		return nil, "", err
	}
	pin, err := fingerprintFile(archive)
	if err != nil {
		return nil, "", err
	}
	return candidate, pin["sha256"].(string), nil
}

func numberedReplayEqual(candidate, observed map[string]numberedPin) error {
	for _, name := range numberedNames {
		a, aok := candidate[name]
		b, bok := observed[name]
		if !aok || !bok || a != b {
			return fmt.Errorf("archive replay differs: %s", name)
		}
	}
	return nil
}

func numberedCheckReplay(root, tag, sha, previous, report, previousFiles string, replay numberedReplayFunc, download func(string, string, int64) error, out io.Writer) error {
	if err := numberedSelection(tag, sha, previous); err != nil {
		return err
	}
	if _, err := os.Lstat(report); err == nil {
		return fmt.Errorf("recovery receipt already exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	actual, err := liveHash(filepath.Join(root, numberedDAT))
	if err != nil {
		return err
	}
	if actual != sha {
		fmt.Fprintf(out, "Recovery proof not required: candidate is not approved snapshot %s\n", tag)
		return nil
	}
	tmp, err := os.MkdirTemp("", "geosite-numbered-recovery-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	candidate, archiveSHA, err := replay(root, tmp)
	if err != nil {
		return err
	}
	baseline, err := stageNumberedRelease(previous, filepath.Join(tmp, "rollback"), previousFiles, filepath.Join(root, numberedRegistry), download)
	if err != nil {
		return err
	}
	lockSHA, err := liveHash(filepath.Join(root, numberedLock))
	if err != nil {
		return err
	}
	receipt := map[string]any{"schema": 1, "tag": tag, "candidate_assets": candidate, "baseline_tag": previous, "baseline_commit": baseline.Commit, "baseline_assets": baseline.Assets, "inputs_lock_sha256": lockSHA, "input_archive_sha256": archiveSHA}
	// Python's sort_keys applied recursively, including each asset pin.
	raw, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	var logical any
	if err = numberedLogicalJSON(raw, &logical); err != nil {
		return err
	}
	raw, err = json.MarshalIndent(logical, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.OpenFile(report, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	_, err = file.Write(append(raw, '\n'))
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	fmt.Fprintf(out, "Numbered recovery verified for %s: all five files match after offline replay\nRollback to %s: all five pinned release files are available without rebuilding\n", tag, previous)
	return nil
}

func numberedReplayCurrent(root string, out io.Writer) error {
	tmp, err := os.MkdirTemp("", "geosite-replay-current-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if _, _, err = numberedArchiveReplay(root, tmp); err != nil {
		return err
	}
	fmt.Fprintln(out, "Current locked input recovery: all five core assets match after offline replay")
	return nil
}
