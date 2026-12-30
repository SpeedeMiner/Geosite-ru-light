package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestProtectedRUTLD(t *testing.T) {
	for _, domain := range []string{"ru", "service.ru", "api.service.su", "пример.рф", "service.xn--p1ai"} {
		if !protectedRUTLD(domain) {
			t.Errorf("%q should be protected", domain)
		}
	}
	for _, domain := range []string{"example.com", "service.ru.example", "service.su.example"} {
		if protectedRUTLD(domain) {
			t.Errorf("%q should not be protected", domain)
		}
	}
}

func TestSourceLockReviewPartitionsAdditionsAndFailsOnLoss(t *testing.T) {
	root := t.TempDir()
	current := filepath.Join(root, "current.dat")
	candidate := filepath.Join(root, "candidate.dat")
	safe := filepath.Join(root, "safe.txt")
	external := filepath.Join(root, "external.jsonl")
	if err := os.WriteFile(current, append(candidateSite("RU", typedRule(3, "old.ru")), candidateSite("BLOCK", typedRule(3, "blocked.example"))...), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(candidate, append(candidateSite("RU", typedRule(3, "old.ru"), typedRule(3, "added.ru"), typedRule(3, "research.example")), candidateSite("BLOCK", typedRule(3, "blocked.example"))...), 0600); err != nil {
		t.Fatal(err)
	}
	if err := sourceLockReview([]string{current, candidate, safe, external}); err != nil {
		t.Fatal(err)
	}
	gotSafe, err := os.ReadFile(safe)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotSafe) != "full:added.ru\n" {
		t.Fatalf("safe additions = %q", gotSafe)
	}
	gotExternal, err := os.ReadFile(external)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotExternal), `"domain":"research.example"`) {
		t.Fatalf("external queue input = %q", gotExternal)
	}
	if err := os.WriteFile(candidate, candidateSite("RU", typedRule(3, "added.ru")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := sourceLockReview([]string{current, candidate, safe, external}); err == nil {
		t.Fatal("expected coverage loss to fail")
	}
}

func TestSourceLockCandidateReleaseGate(t *testing.T) {
	script, err := filepath.Abs("../../tools/review_source_lock_candidate.sh")
	if err != nil {
		t.Fatal(err)
	}
	workflowRaw, err := os.ReadFile("../../.github/workflows/source-lock-proposal.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(workflowRaw)
	if strings.Count(workflow, "blocked=false") != 1 ||
		!strings.Contains(workflow, "if bash tools/review_source_lock_candidate.sh \"$RUNNER_TEMP\" >> \"$report\" 2>&1; then\n              blocked=false") {
		t.Fatal("workflow must only unblock a successful candidate review")
	}
	if !strings.Contains(workflow, "git reset --hard origin/main\n            git clean -fdx") || strings.Contains(workflow, "git rebase") {
		t.Fatal("workflow must rebuild the candidate from a clean current main on every attempt")
	}

	for _, tc := range []struct {
		name, gateExit, prepareExit, wantReport string
		wantExit                                int
	}{
		{"approved", "0", "0", "Candidate passed release-check", 0},
		{"unapproved-external", "3", "0", "release-check against rolling and floor failed (exit 3)", 3},
		{"prepare-error", "0", "7", "CAS input fixture unavailable", 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, content string) {
				t.Helper()
				path := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0700); err != nil {
					t.Fatal(err)
				}
			}
			write("go", "#!/bin/bash\nexit 0\n")
			write("jq", "#!/bin/bash\nexit 0\n")
			write("tools/build_geosite_dat.sh", "#!/bin/bash\n: > \"$OUTPUT_FILE\"\n")
			write("curl", `#!/bin/bash
set -eu
while [[ "$1" != -o ]]; do
  url="$1"
  shift
done
case "$url" in
  */latest-optimized/geosite_RU.dat) printf rolling > "$2" ;;
  */latest-optimized/geosite_RU.dat.sha256sum) printf '%s  geosite_RU.dat\n' "$ROLLING_SHA" > "$2" ;;
  */v11.5/geosite_RU.dat) printf floor > "$2" ;;
  *) exit 90 ;;
esac
`)
			write("geosite-delta", `#!/bin/bash
set -eu
case "$1" in
  reviewed-tree)
    if [[ "$PREPARE_EXIT" != 0 ]]; then
      echo 'CAS input fixture unavailable' >&2
    fi
    exit "$PREPARE_EXIT" ;;
  source-lock-review | dat-assertions) ;;
  release-check)
    [[ "$(cat "$2")" == rolling && "$(cat "$3")" == floor && -f "$4" &&
       "$6" == "$RU_APPROVED_MANIFEST" && "$7" == "$RU_REVIEW_DECISIONS" ]] || exit 91
    echo "Gate report for exit $GATE_EXIT" > "$5"
    exit "$GATE_EXIT" ;;
  *) exit 92 ;;
esac
`)
			cmd := exec.Command("bash", script, dir)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"PATH="+dir+":"+os.Getenv("PATH"), "GITHUB_REPOSITORY=fixture/project",
				"OUTPUT_FILE=candidate.dat", "RU_APPROVED_MANIFEST=approvals.txt",
				"RU_REVIEW_DECISIONS=reviews.tsv", "RELEASE_FLOOR_TAG=v11.5",
				fmt.Sprintf("ROLLING_SHA=%x", sha256.Sum256([]byte("rolling"))),
				fmt.Sprintf("RELEASE_FLOOR_SHA256=%x", sha256.Sum256([]byte("floor"))),
				"GATE_EXIT="+tc.gateExit, "PREPARE_EXIT="+tc.prepareExit,
			)
			output, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != tc.wantExit || !strings.Contains(string(output), tc.wantReport) {
				t.Fatalf("candidate review output=%s err=%v", output, err)
			}
		})
	}
}
