package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	reviewBotEmail       = "41898282+github-actions[bot]@users.noreply.github.com"
	reviewMaxReportBytes = 2 * 1024 * 1024
	reviewMaxBodyChars   = 45000
)

var (
	reviewRepoRe  = regexp.MustCompile(`^[\w.-]+/[\w.-]+$`)
	reviewRunIDRe = regexp.MustCompile(`^[0-9]+$`)
	reviewTrailer = regexp.MustCompile(`(?m)^Geosite-Review-Run: ([0-9]+)$`)
)

type reviewDraftConfig struct {
	Branch        string
	ReportPath    string
	Title         string
	CommitMessage string
	Marker        string
}

func (c reviewDraftConfig) branchRef() string { return "refs/heads/" + c.Branch }

var weeklyReviewConfig = reviewDraftConfig{
	Branch:        "auto/weekly-ru-candidates",
	ReportPath:    "reviews/weekly-ru-candidates.md",
	Title:         "Review weekly RU Geosite candidates",
	CommitMessage: "chore: refresh weekly RU Geosite candidate report",
	Marker:        "<!-- geosite-weekly-ru-candidates -->",
}

var promotionCapConfig = reviewDraftConfig{
	Branch:        "auto/promotion-cap-review",
	ReportPath:    "reviews/auto-promotion-cap.md",
	Title:         "Review auto-promotion safety cap",
	CommitMessage: "chore: refresh auto-promotion safety cap report",
	Marker:        "<!-- geosite-auto-promotion-cap -->",
}

var maintenanceDraftConfig = reviewDraftConfig{
	Branch:        "auto/maintenance-review",
	ReportPath:    "reviews/maintenance.md",
	Title:         "Review Geosite RU maintenance dossier",
	CommitMessage: "chore: refresh Geosite RU maintenance dossier",
	Marker:        "<!-- geosite-maintenance-review -->",
}

func reviewRunCmd(env []string, input string, allowMissing bool, stripOutput bool, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if env != nil {
		cmd.Env = env
	}
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		if allowMissing {
			if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 2 {
				return "", nil
			}
		}
		return "", fmt.Errorf("%s failed: %s", name, strings.TrimSpace(stderr.String()))
	}
	if stripOutput {
		return strings.TrimSpace(stdout.String()), nil
	}
	return stdout.String(), nil
}

func reviewGit(env []string, input string, stripOutput bool, args ...string) (string, error) {
	return reviewRunCmd(env, input, false, stripOutput, "git", args...)
}

func reviewRemote(allowMissing bool, args ...string) (string, error) {
	full := append([]string{"-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential"}, args...)
	return reviewRunCmd(nil, "", allowMissing, true, "git", full...)
}

func reviewGH(input string, args ...string) (string, error) {
	return reviewRunCmd(nil, input, false, true, "gh", args...)
}

func reviewRemoteSHA(ref string) (string, error) {
	out, err := reviewRemote(true, "ls-remote", "--exit-code", "--refs", "origin", ref)
	if err != nil {
		return "", err
	}
	if out == "" {
		return "", nil
	}
	parts := strings.Split(out, "\t")
	if len(parts) != 2 || parts[1] != ref || !stateOIDRe.MatchString(parts[0]) {
		return "", fmt.Errorf("unexpected git response for %s", ref)
	}
	return parts[0], nil
}

type reviewPRInfo struct {
	Number     int
	IsDraft    bool
	Body       string
	URL        string
	HeadRefOid string
}

func reviewLookupPR(repo string, cfg reviewDraftConfig) (*reviewPRInfo, error) {
	owner := strings.Split(repo, "/")[0]
	resp, err := reviewGH("", "api", "--method", "GET", fmt.Sprintf("repos/%s/pulls", repo),
		"-f", "state=open", "-f", "base=main", "-f", fmt.Sprintf("head=%s:%s", owner, cfg.Branch))
	if err != nil {
		return nil, err
	}
	var prs []struct {
		Number  int    `json:"number"`
		Draft   bool   `json:"draft"`
		Body    string `json:"body"`
		HTMLURL string `json:"html_url"`
		User    struct {
			Login string `json:"login"`
		} `json:"user"`
		Head struct {
			Ref  string `json:"ref"`
			SHA  string `json:"sha"`
			Repo *struct {
				FullName string `json:"full_name"`
			} `json:"repo"`
		} `json:"head"`
	}
	if err := json.Unmarshal([]byte(resp), &prs); err != nil {
		return nil, err
	}
	var owned []reviewPRInfo
	for _, pr := range prs {
		if pr.Head.Repo != nil && strings.EqualFold(pr.Head.Repo.FullName, repo) && pr.Head.Ref == cfg.Branch {
			if !pr.Draft || pr.User.Login != "github-actions[bot]" || !strings.HasPrefix(pr.Body, cfg.Marker+"\n") {
				return nil, fmt.Errorf("existing PR is not an automation-managed draft; leaving it unchanged")
			}
			owned = append(owned, reviewPRInfo{
				Number:     pr.Number,
				IsDraft:    pr.Draft,
				Body:       pr.Body,
				URL:        pr.HTMLURL,
				HeadRefOid: pr.Head.SHA,
			})
		}
	}
	if len(owned) > 1 {
		return nil, fmt.Errorf("multiple open PRs match the automation branch")
	}
	if len(owned) == 0 {
		return nil, nil
	}
	return &owned[0], nil
}

func reviewReportCommit(tip string, cfg reviewDraftConfig) (string, error) {
	meta, err := reviewGit(nil, "", true, "show", "-s", "--format=%ae%n%s", tip)
	if err != nil {
		return "", err
	}
	lines := strings.Split(meta, "\n")
	if len(lines) < 2 || lines[0] != reviewBotEmail || lines[1] != cfg.CommitMessage {
		return "", fmt.Errorf("weekly branch has a human commit; leaving it unchanged")
	}
	parent, err := reviewGit(nil, "", true, "rev-parse", tip+"^1")
	if err != nil {
		return "", err
	}
	diff, err := reviewGit(nil, "", true, "diff", "--name-only", parent, tip)
	if err != nil {
		return "", err
	}
	if diff != cfg.ReportPath {
		return "", fmt.Errorf("weekly branch contains changes beyond the report")
	}
	tree, err := reviewGit(nil, "", true, "ls-tree", tip, "--", cfg.ReportPath)
	if err != nil {
		return "", err
	}
	fields := strings.Fields(tree)
	if len(fields) < 2 || fields[0] != "100644" || fields[1] != "blob" {
		return "", fmt.Errorf("invalid review report blob")
	}
	sizeStr, err := reviewGit(nil, "", true, "cat-file", "-s", tip+":"+cfg.ReportPath)
	if err != nil {
		return "", err
	}
	size, err := strconv.Atoi(sizeStr)
	if err != nil || size <= 0 || size > reviewMaxReportBytes {
		return "", fmt.Errorf("invalid review report size")
	}
	return reviewGit(nil, "", false, "show", tip+":"+cfg.ReportPath)
}

func reviewPushArgs(commit, tip string, cfg reviewDraftConfig) []string {
	lease := fmt.Sprintf("--force-with-lease=%s:%s", cfg.branchRef(), tip)
	return []string{"push", lease, "origin", fmt.Sprintf("%s:%s", commit, cfg.branchRef())}
}

func reviewOriginalRun(tip string) (string, error) {
	msg, err := reviewGit(nil, "", false, "show", "-s", "--format=%B", tip)
	if err != nil {
		return "", err
	}
	matches := reviewTrailer.FindAllStringSubmatch(msg, -1)
	if len(matches) > 1 {
		return "", fmt.Errorf("ambiguous review run provenance")
	}
	if len(matches) == 1 {
		return matches[0][1], nil
	}
	return "", nil
}

func reviewMakeWeeklyBody(report, repoURL, runID, commit string) string {
	header := fmt.Sprintf("%s\n"+
		"The daily build detected unreviewed semantic changes (RU additions, losses or protected categories) and **did not publish the candidate**.\n\n"+
		"This branch contains only the report. To accept a rule, make a deliberate change "+
		"to the approval manifest and, if needed, the local rule list in a separate PR. "+
		"Merging this report alone does not approve anything.\n\n"+
		"- [Workflow run and artifacts](%s/actions/runs/%s)\n"+
		"- [Full semantic report](%s/blob/%s/%s)\n\n",
		weeklyReviewConfig.Marker, repoURL, runID, repoURL, commit, weeklyReviewConfig.ReportPath)
	room := reviewMaxBodyChars - len(header)
	if len(report) > room {
		tail := "\n\n_Excerpt only. See the full report linked above._\n"
		cut := report[:room-len(tail)]
		if idx := strings.LastIndex(cut, "\n"); idx >= 0 {
			cut = cut[:idx]
		}
		report = cut + tail
	}
	return header + report
}

func reviewMakeCapBody(report, repoURL, commit string) string {
	body := promotionCapConfig.Marker + "\nSafety cap exceeded. This PR contains only the report; no rules or state were applied.\n\n"
	body += fmt.Sprintf("[Full report](%s/blob/%s/%s)\n\n", repoURL, commit, promotionCapConfig.ReportPath)
	room := reviewMaxBodyChars - len(body)
	if len(report) > room {
		report = report[:room]
	}
	return body + report
}

func reviewMakeMaintenanceBody(report, repoURL, runID, commit string) string {
	header := fmt.Sprintf("%s\n"+
		"Manual maintenance review only; no routing or State change is authorized.\n\n"+
		"- [Workflow evidence](%s/actions/runs/%s)\n"+
		"- [Complete dossier](%s/blob/%s/%s)\n\n",
		maintenanceDraftConfig.Marker, repoURL, runID, repoURL, commit, maintenanceDraftConfig.ReportPath)
	room := reviewMaxBodyChars - len(header)
	if len(report) > room {
		cut := report[:room-100]
		if idx := strings.LastIndex(cut, "\n"); idx >= 0 {
			cut = cut[:idx]
		}
		report = cut + "\n\nSee the full linked dossier for the remaining evidence."
	}
	return header + report
}

func reviewVerifyBody(repoURL string, pr *reviewPRInfo, tip string, cfg reviewDraftConfig, bodyFn func(report, runID, commit string) (string, error)) (string, error) {
	pat := regexp.MustCompile(regexp.QuoteMeta(repoURL) + `/blob/([0-9a-f]{40})/` + regexp.QuoteMeta(cfg.ReportPath) + `\)`)
	links := pat.FindAllStringSubmatch(pr.Body, -1)
	if len(links) != 1 {
		return "", fmt.Errorf("draft report link missing or ambiguous; leaving it unchanged")
	}
	linked := links[0][1]
	if linked != tip {
		if _, err := reviewGit(nil, "", true, "merge-base", "--is-ancestor", linked, tip); err != nil {
			return "", fmt.Errorf("draft points outside report ancestry")
		}
	}
	report, err := reviewReportCommit(linked, cfg)
	if err != nil {
		return "", err
	}
	runID, err := reviewOriginalRun(linked)
	if err != nil {
		return "", err
	}
	expected, err := bodyFn(report, runID, linked)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(pr.Body) != strings.TrimSpace(expected) {
		return "", fmt.Errorf("draft body contains manual edits; leaving it unchanged")
	}
	return linked, nil
}

func reviewUpdateBranch(base, tip, report, runID string, cfg reviewDraftConfig) (string, error) {
	if tip != "" {
		if _, err := reviewRemote(false, "fetch", "--no-tags", "origin", cfg.branchRef()); err != nil {
			return "", err
		}
		fh, err := reviewGit(nil, "", true, "rev-parse", "FETCH_HEAD")
		if err != nil || fh != tip {
			return "", fmt.Errorf("weekly branch moved while fetching; refusing to overwrite it")
		}
		prior, err := reviewReportCommit(tip, cfg)
		if err != nil {
			return "", err
		}
		if prior == report {
			mSHA, _ := reviewRemoteSHA("refs/heads/main")
			bSHA, _ := reviewRemoteSHA(cfg.branchRef())
			if mSHA != base || bSHA != tip {
				return "", fmt.Errorf("main or report branch moved before reuse")
			}
			return tip, nil
		}
	}
	tmpDir, err := os.MkdirTemp("", "geosite-review-index-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpDir)
	env := append(os.Environ(),
		"GIT_INDEX_FILE="+filepath.Join(tmpDir, "index"),
		"GIT_AUTHOR_NAME=github-actions[bot]",
		"GIT_AUTHOR_EMAIL="+reviewBotEmail,
		"GIT_COMMITTER_NAME=github-actions[bot]",
		"GIT_COMMITTER_EMAIL="+reviewBotEmail,
	)
	if _, err := reviewGit(env, "", true, "read-tree", base); err != nil {
		return "", err
	}
	blobSHA, err := reviewGit(env, report, true, "hash-object", "-w", "--stdin")
	if err != nil {
		return "", err
	}
	if _, err := reviewGit(env, "", true, "update-index", "--add", "--cacheinfo", fmt.Sprintf("100644,%s,%s", blobSHA, cfg.ReportPath)); err != nil {
		return "", err
	}
	treeSHA, err := reviewGit(env, "", true, "write-tree")
	if err != nil {
		return "", err
	}
	commitArgs := []string{"commit-tree", treeSHA, "-p", base}
	msg := cfg.CommitMessage
	if runID != "" {
		if !reviewRunIDRe.MatchString(runID) {
			return "", fmt.Errorf("invalid review run provenance")
		}
		msg += "\n\nGeosite-Review-Run: " + runID
	}
	commitArgs = append(commitArgs, "-m", msg)
	commit, err := reviewGit(env, "", true, commitArgs...)
	if err != nil {
		return "", err
	}
	diff, err := reviewGit(nil, "", true, "diff", "--name-only", base, commit)
	if err != nil || diff != cfg.ReportPath {
		return "", fmt.Errorf("refusing to publish anything other than the review report")
	}
	mSHA, _ := reviewRemoteSHA("refs/heads/main")
	bSHA, _ := reviewRemoteSHA(cfg.branchRef())
	if mSHA != base || bSHA != tip {
		return "", fmt.Errorf("main or weekly branch moved; refusing to publish a stale report")
	}
	if _, err := reviewRemote(false, reviewPushArgs(commit, tip, cfg)...); err != nil {
		return "", err
	}
	after, _ := reviewRemoteSHA(cfg.branchRef())
	if after != commit {
		return "", fmt.Errorf("weekly branch moved after push")
	}
	return commit, nil
}

func reviewWaitForDraftHead(repo string, prev *reviewPRInfo, commit string, cfg reviewDraftConfig) error {
	delays := []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}
	for attempt := 0; attempt <= len(delays); attempt++ {
		cur, err := reviewLookupPR(repo, cfg)
		if err != nil {
			return err
		}
		if cur == nil || cur.Number != prev.Number || cur.Body != prev.Body ||
			(cur.HeadRefOid != prev.HeadRefOid && cur.HeadRefOid != commit) {
			return fmt.Errorf("draft PR changed while preparing the new report")
		}
		if cur.HeadRefOid == commit {
			bSHA, _ := reviewRemoteSHA(cfg.branchRef())
			if bSHA != commit {
				return fmt.Errorf("weekly branch moved while preparing the new report")
			}
			return nil
		}
		if attempt < len(delays) {
			time.Sleep(delays[attempt])
		}
	}
	return fmt.Errorf("GitHub has not refreshed the draft head after the branch update")
}

func reviewFinishDraft(repo, base string, pr *reviewPRInfo, commit, body string, cfg reviewDraftConfig) (string, error) {
	mSHA, _ := reviewRemoteSHA("refs/heads/main")
	bSHA, _ := reviewRemoteSHA(cfg.branchRef())
	if mSHA != base || bSHA != commit {
		return "", fmt.Errorf("main or report branch moved before draft update")
	}
	var url string
	if pr != nil {
		if err := reviewWaitForDraftHead(repo, pr, commit, cfg); err != nil {
			return "", err
		}
		if mNow, _ := reviewRemoteSHA("refs/heads/main"); mNow != base {
			return "", fmt.Errorf("main moved before draft update")
		}
		payload, _ := json.Marshal(map[string]string{"body": body})
		if _, err := reviewGH(string(payload), "api", "--method", "PATCH",
			fmt.Sprintf("repos/%s/pulls/%d", repo, pr.Number), "--input", "-"); err != nil {
			return "", err
		}
		url = pr.URL
	} else {
		if existing, err := reviewLookupPR(repo, cfg); err != nil || existing != nil {
			return "", fmt.Errorf("another draft appeared; refusing duplicate creation")
		}
		out, err := reviewGH(body, "pr", "create", "--repo", repo, "--base", "main",
			"--head", cfg.Branch, "--title", cfg.Title, "--draft", "--body-file", "-")
		if err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "not permitted to create or approve pull requests") {
				return "", fmt.Errorf("repository Actions setting blocks PR creation; report remains in artifacts")
			}
			return "", err
		}
		url = out
	}
	cur, err := reviewLookupPR(repo, cfg)
	if err != nil || cur == nil || (pr != nil && cur.Number != pr.Number) ||
		cur.HeadRefOid != commit || strings.TrimSpace(cur.Body) != strings.TrimSpace(body) {
		return "", fmt.Errorf("draft update not confirmed; inspect before retrying")
	}
	if bNow, _ := reviewRemoteSHA(cfg.branchRef()); bNow != commit {
		return "", fmt.Errorf("draft update not confirmed; inspect before retrying")
	}
	if mNow, _ := reviewRemoteSHA("refs/heads/main"); mNow != base {
		return "", fmt.Errorf("draft update not confirmed; inspect before retrying")
	}
	return url, nil
}

func reviewReadBounded(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	buf := make([]byte, reviewMaxReportBytes+1)
	n, _ := f.Read(buf)
	if n > reviewMaxReportBytes {
		return "", fmt.Errorf("semantic report exceeds size limit")
	}
	return string(buf[:n]), nil
}

func publishWeeklyReviewCommand(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: publish-weekly-review <report.md>")
	}
	if !vpnWeeklyContextEnv() {
		return fmt.Errorf("weekly write is allowed only from the main schedule")
	}
	repo := os.Getenv("GITHUB_REPOSITORY")
	base := os.Getenv("GITHUB_SHA")
	server := strings.TrimRight(os.Getenv("GITHUB_SERVER_URL"), "/")
	runID := os.Getenv("GITHUB_RUN_ID")
	if !reviewRepoRe.MatchString(repo) || !stateOIDRe.MatchString(base) {
		return fmt.Errorf("invalid GitHub repository or revision")
	}
	if !reviewRunIDRe.MatchString(runID) || !strings.HasPrefix(server, "https://") {
		return fmt.Errorf("invalid GitHub run URL")
	}
	if mSHA, err := reviewRemoteSHA("refs/heads/main"); err != nil || mSHA != base {
		return fmt.Errorf("main advanced after this candidate was built; rerun before updating the draft")
	}
	report, err := reviewReadBounded(args[0])
	if err != nil {
		return err
	}
	if !strings.HasPrefix(report, "# Semantic comparison: release DAT vs candidate\n") {
		return fmt.Errorf("unexpected semantic report format")
	}
	cfg := weeklyReviewConfig
	pr, err := reviewLookupPR(repo, cfg)
	if err != nil {
		return err
	}
	tip, err := reviewRemoteSHA(cfg.branchRef())
	if err != nil {
		return err
	}
	if pr != nil && pr.HeadRefOid != tip {
		return fmt.Errorf("draft PR and weekly branch are out of sync")
	}
	repoURL := server + "/" + repo
	if tip != "" {
		if _, err := reviewRemote(false, "fetch", "--no-tags", "origin", cfg.branchRef()); err != nil {
			return err
		}
		if fh, err := reviewGit(nil, "", true, "rev-parse", "FETCH_HEAD"); err != nil || fh != tip {
			return fmt.Errorf("weekly branch moved while fetching")
		}
		if _, err := reviewReportCommit(tip, cfg); err != nil {
			return err
		}
	}
	var linked string
	if pr != nil {
		runPat := regexp.MustCompile(regexp.QuoteMeta(repoURL) + `/actions/runs/([0-9]+)\)`)
		linked, err = reviewVerifyBody(repoURL, pr, tip, cfg, func(rep, origRun, cmt string) (string, error) {
			runs := runPat.FindAllStringSubmatch(pr.Body, -1)
			if len(runs) != 1 || (origRun != "" && origRun != runs[0][1]) {
				return "", fmt.Errorf("draft run provenance changed; leaving it unchanged")
			}
			return reviewMakeWeeklyBody(rep, repoURL, runs[0][1], cmt), nil
		})
		if err != nil {
			return err
		}
	}
	commit, err := reviewUpdateBranch(base, tip, report, runID, cfg)
	if err != nil {
		return err
	}
	var url string
	if pr != nil && linked == commit {
		url = pr.URL
	} else {
		prov, err := reviewOriginalRun(commit)
		if err != nil || prov == "" {
			return fmt.Errorf("legacy report has no original run provenance; manual reconciliation required")
		}
		body := reviewMakeWeeklyBody(report, repoURL, prov, commit)
		url, err = reviewFinishDraft(repo, base, pr, commit, body, cfg)
		if err != nil {
			return err
		}
	}
	if sumPath := os.Getenv("GITHUB_STEP_SUMMARY"); sumPath != "" {
		if f, err := os.OpenFile(sumPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644); err == nil {
			fmt.Fprintf(f, "### [Weekly RU review draft](%s)\n\nNo candidate was published.\n", url)
			f.Close()
		}
	}
	fmt.Println(url)
	return nil
}

func publishPromotionCap(path, base string) (string, error) {
	ev := os.Getenv("GITHUB_EVENT_NAME")
	mSHA, _ := reviewRemoteSHA("refs/heads/main")
	if os.Getenv("GITHUB_REF") != "refs/heads/main" ||
		(ev != "schedule" && ev != "workflow_dispatch") ||
		base != os.Getenv("GITHUB_SHA") || mSHA != base {
		return "", fmt.Errorf("cap review is restricted to current trusted main")
	}
	repo := os.Getenv("GITHUB_REPOSITORY")
	if !reviewRepoRe.MatchString(repo) {
		return "", fmt.Errorf("invalid repository")
	}
	report, err := reviewReadBounded(path)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(report, "# Auto-promotion review\n") || !strings.Contains(report, "Safety cap exceeded: True") {
		return "", fmt.Errorf("not a blocked promotion report")
	}
	cfg := promotionCapConfig
	pr, err := reviewLookupPR(repo, cfg)
	if err != nil {
		return "", err
	}
	tip, err := reviewRemoteSHA(cfg.branchRef())
	if err != nil {
		return "", err
	}
	if pr != nil && pr.HeadRefOid != tip {
		return "", fmt.Errorf("cap draft and report branch out of sync")
	}
	if tip != "" {
		if _, err := reviewRemote(false, "fetch", "--no-tags", "origin", cfg.branchRef()); err != nil {
			return "", err
		}
		if fh, err := reviewGit(nil, "", true, "rev-parse", "FETCH_HEAD"); err != nil || fh != tip {
			return "", fmt.Errorf("cap report branch moved while fetching")
		}
		if _, err := reviewReportCommit(tip, cfg); err != nil {
			return "", err
		}
	}
	repoURL := "https://github.com/" + repo
	var linked string
	if pr != nil {
		linked, err = reviewVerifyBody(repoURL, pr, tip, cfg, func(rep, _, cmt string) (string, error) {
			return reviewMakeCapBody(rep, repoURL, cmt), nil
		})
		if err != nil {
			return "", err
		}
	}
	commit, err := reviewUpdateBranch(base, tip, report, os.Getenv("GITHUB_RUN_ID"), cfg)
	if err != nil {
		return "", err
	}
	if pr != nil && linked == commit {
		return pr.URL, nil
	}
	return reviewFinishDraft(repo, base, pr, commit, reviewMakeCapBody(report, repoURL, commit), cfg)
}
