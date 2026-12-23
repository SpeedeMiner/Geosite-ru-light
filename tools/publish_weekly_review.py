"""Publish only the blocked semantic report to a single bot-owned draft PR."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

BRANCH = "auto/weekly-ru-candidates"
BRANCH_REF = f"refs/heads/{BRANCH}"
REPORT = "reviews/weekly-ru-candidates.md"
TITLE = "Review weekly RU Geosite candidates"
BOT_EMAIL = "41898282+github-actions[bot]@users.noreply.github.com"
COMMIT_MESSAGE = "chore: refresh weekly RU Geosite candidate report"
MARKER = "<!-- geosite-weekly-ru-candidates -->"
MAX_REPORT_BYTES = 2 * 1024 * 1024
MAX_BODY_CHARS = 45_000


def command(*args, input_text=None, env=None, allow_missing=False, strip_output=True):
    result = subprocess.run(
        args, input=input_text, env=env, capture_output=True, text=True, check=False, timeout=60
    )
    if result.returncode == 2 and allow_missing:
        return ""
    if result.returncode:
        raise RuntimeError(f"{args[0]} failed ({result.returncode}): {result.stderr.strip()}")
    return result.stdout.strip() if strip_output else result.stdout


def git(*args, input_text=None, env=None, strip_output=True):
    return command("git", *args, input_text=input_text, env=env, strip_output=strip_output)


def remote(*args, allow_missing=False):
    # Do not place the token in a URL, git config, or a process argument.
    return command(
        "git", "-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential",
        *args, allow_missing=allow_missing,
    )


def gh(*args, input_text=None):
    return command("gh", *args, input_text=input_text)


def read_report(path):
    with Path(path).open("rb") as handle:
        data = handle.read(MAX_REPORT_BYTES + 1)
    if len(data) > MAX_REPORT_BYTES:
        raise ValueError("semantic report exceeds size limit")
    text = data.decode("utf-8")
    if not text.startswith("# Semantic comparison: release DAT vs candidate\n"):
        raise ValueError("unexpected semantic report format")
    return text


def make_body(report, repo_url, run_id, commit):
    header = (
        f"{MARKER}\n"
        "The daily build detected unreviewed semantic changes (RU additions, losses or protected categories) and **did not publish the candidate**.\n\n"
        "This branch contains only the report. To accept a rule, make a deliberate change "
        "to the approval manifest and, if needed, the local rule list in a separate PR. "
        "Merging this report alone does not approve anything.\n\n"
        f"- [Workflow run and artifacts]({repo_url}/actions/runs/{run_id})\n"
        f"- [Full semantic report]({repo_url}/blob/{commit}/{REPORT})\n\n"
    )
    room = MAX_BODY_CHARS - len(header)
    if len(report) > room:
        # Keep the complete category summary and as many complete lines as fit.
        tail = "\n\n_Excerpt only. See the full report linked above._\n"
        report = report[:room - len(tail)].rsplit("\n", 1)[0] + tail
    return header + report


def lookup_pr(repo):
    # Use the repository REST endpoint with an owner-qualified head filter.
    # It reads the PR itself rather than the indexed gh pr list search.
    response = gh(
        "api", "--method", "GET", f"repos/{repo}/pulls", "-f", "state=open",
        "-f", "base=main", "-f", f"head={repo.split('/')[0]}:{BRANCH}",
    )
    owned = [
        pr for pr in json.loads(response)
        if (pr["head"].get("repo") or {}).get("full_name", "").lower() == repo.lower()
        and pr["head"]["ref"] == BRANCH
    ]
    if len(owned) > 1:
        raise RuntimeError("multiple open PRs match the automation branch")
    if not owned:
        return None
    pr = owned[0]
    if (not pr["draft"] or pr["user"]["login"] != "github-actions[bot]"
            or not (pr["body"] or "").startswith(MARKER + "\n")):
        raise RuntimeError("existing PR is not an automation-managed draft; leaving it unchanged")
    return dict(number=pr["number"], isDraft=pr["draft"], body=pr["body"],
                url=pr["html_url"], headRefOid=pr["head"]["sha"])


def wait_for_draft_head(repo, previous, commit, pause=time.sleep):
    # A successful git push can precede propagation to PR metadata. Wait
    # only for that known stale SHA. Never replace an unexpected edit.
    delays = (1, 2, 4, 8)
    for attempt in range(len(delays) + 1):
        current = lookup_pr(repo)
        if (not current or current["number"] != previous["number"]
                or current["body"] != previous["body"]
                or current["headRefOid"] not in (previous["headRefOid"], commit)):
            raise RuntimeError("draft PR changed while preparing the new report")
        if current["headRefOid"] == commit:
            if remote_sha(BRANCH_REF) != commit:
                raise RuntimeError("weekly branch moved while preparing the new report")
            return
        if attempt < len(delays):
            pause(delays[attempt])
    raise RuntimeError("GitHub has not refreshed the draft head after the branch update")


def remote_sha(ref):
    result = remote("ls-remote", "--exit-code", "--refs", "origin", ref, allow_missing=True)
    if not result:
        return None
    sha, actual = result.split("\t")
    if actual != ref or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise RuntimeError(f"unexpected git response for {ref}")
    return sha


def report_commit(tip):
    email,message=git("show","-s","--format=%ae%n%s",tip).splitlines()
    if (email,message)!=(BOT_EMAIL,COMMIT_MESSAGE):
        raise RuntimeError("weekly branch has a human commit; leaving it unchanged")
    parent=git("rev-parse",f"{tip}^1")
    if git("diff","--name-only",parent,tip)!=REPORT:
        raise RuntimeError("weekly branch contains changes beyond the report")
    if git("ls-tree",tip,"--",REPORT).split()[:2]!=["100644","blob"]:
        raise RuntimeError("invalid review report blob")
    size=git("cat-file","-s",f"{tip}:{REPORT}")
    if not size.isdecimal() or not 0<int(size)<=MAX_REPORT_BYTES:
        raise RuntimeError("invalid review report size")
    return git("show",f"{tip}:{REPORT}",strip_output=False)


def original_run(tip):
    message=git("show","-s","--format=%B",tip)
    trailers=re.findall(r"^Geosite-Review-Run: ([0-9]+)$",message,re.MULTILINE)
    if len(trailers)>1:
        raise RuntimeError("ambiguous review run provenance")
    return trailers[0] if trailers else None


def verify_body(repo_url,pr,tip,*,cap=False):
    """Accept only a generated body for the current or an ancestral report.

    Legacy bodies have no commit-bound run trailer; validate their exact
    generated text using the recorded link. Never accept arbitrary edits.
    """
    pattern=re.escape(repo_url)+r"/blob/([0-9a-f]{40})/"+re.escape(REPORT)+r"\)"
    links=re.findall(pattern,pr["body"])
    if len(links)!=1:
        raise RuntimeError("draft report link missing or ambiguous; leaving it unchanged")
    linked=links[0]
    if linked!=tip:
        try:
            git("merge-base","--is-ancestor",linked,tip)
        except RuntimeError as exc:
            raise RuntimeError("draft points outside report ancestry") from exc
    report=report_commit(linked)
    if cap:
        expected=make_cap_body(report,repo_url,linked)
    else:
        runs=re.findall(re.escape(repo_url)+r"/actions/runs/([0-9]+)\)",pr["body"])
        if len(runs)!=1 or (original_run(linked) not in (None,runs[0])):
            raise RuntimeError("draft run provenance changed; leaving it unchanged")
        expected=make_body(report,repo_url,runs[0],linked)
    if pr["body"].strip()!=expected.strip():
        raise RuntimeError("draft body contains manual edits; leaving it unchanged")
    return linked


def make_cap_body(report,repo_url,commit):
    body=MARKER+"\nSafety cap exceeded. This PR contains only the report; no rules or state were applied.\n\n"
    body+=f"[Full report]({repo_url}/blob/{commit}/{REPORT})\n\n"
    return body+report[:MAX_BODY_CHARS-len(body)]


def update_branch(base, tip, report, *, run_id=None):
    # A temporary index builds a commit without modifying the checked-out files.
    if tip:
        remote("fetch", "--no-tags", "origin", BRANCH_REF)
        if git("rev-parse", "FETCH_HEAD") != tip:
            raise RuntimeError("weekly branch moved while fetching; refusing to overwrite it")
        prior_report=report_commit(tip)
        if prior_report == report:
            if remote_sha("refs/heads/main") != base or remote_sha(BRANCH_REF) != tip:
                raise RuntimeError("main or report branch moved before reuse")
            return tip

    with tempfile.TemporaryDirectory(prefix="geosite-review-index-") as tmp:
        env = dict(os.environ, GIT_INDEX_FILE=str(Path(tmp) / "index"))
        env.update(
            GIT_AUTHOR_NAME="github-actions[bot]", GIT_AUTHOR_EMAIL=BOT_EMAIL,
            GIT_COMMITTER_NAME="github-actions[bot]", GIT_COMMITTER_EMAIL=BOT_EMAIL,
        )
        git("read-tree", base, env=env)
        blob = git("hash-object", "-w", "--stdin", input_text=report, env=env)
        git("update-index", "--add", "--cacheinfo", f"100644,{blob},{REPORT}", env=env)
        tree = git("write-tree", env=env)
        parents = ["-p", base]
        if tip and tip != base:
            parents.extend(("-p", tip))
        message=COMMIT_MESSAGE
        if run_id is not None:
            if not isinstance(run_id,str) or not re.fullmatch(r"[0-9]+",run_id):
                raise ValueError("invalid review run provenance")
            message+=f"\n\nGeosite-Review-Run: {run_id}"
        commit = git("commit-tree", tree, *parents, "-m", message, env=env)
    if git("diff", "--name-only", base, commit) != REPORT:
        raise RuntimeError("refusing to publish anything other than the review report")
    if remote_sha("refs/heads/main") != base or remote_sha(BRANCH_REF) != tip:
        raise RuntimeError("main or weekly branch moved; refusing to publish a stale report")
    # No force push, branch deletions, release access, approvals, or merge.
    remote("push", "origin", f"{commit}:{BRANCH_REF}")
    if remote_sha(BRANCH_REF)!=commit:
        raise RuntimeError("weekly branch moved after push")
    return commit


def finish_draft(repo,base,pr,commit,body):
    if remote_sha("refs/heads/main")!=base or remote_sha(BRANCH_REF)!=commit:
        raise RuntimeError("main or report branch moved before draft update")
    if pr:
        wait_for_draft_head(repo,pr,commit)
        if remote_sha("refs/heads/main")!=base:
            raise RuntimeError("main moved before draft update")
        gh("api","--method","PATCH",f"repos/{repo}/pulls/{pr['number']}",
           "--input","-",input_text=json.dumps({"body":body}))
        url=pr["url"]
    else:
        if lookup_pr(repo) is not None:
            raise RuntimeError("another draft appeared; refusing duplicate creation")
        try:
            url=gh("pr","create","--repo",repo,"--base","main","--head",BRANCH,
                   "--title",TITLE,"--draft","--body-file","-",input_text=body)
        except RuntimeError as error:
            if "not permitted to create or approve pull requests" in str(error).lower():
                raise RuntimeError("repository Actions setting blocks PR creation; report remains in artifacts") from error
            raise
    current=lookup_pr(repo)
    if (not current or (pr and current["number"]!=pr["number"])
            or current["headRefOid"]!=commit or current["body"].strip()!=body.strip()
            or remote_sha(BRANCH_REF)!=commit or remote_sha("refs/heads/main")!=base):
        raise RuntimeError("draft update not confirmed; inspect before retrying")
    return url


def publish(path):
    from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('weekly_run'); weekly_context = _w4_m.weekly_context
    repo = os.environ["GITHUB_REPOSITORY"]
    base = os.environ["GITHUB_SHA"]
    server = os.environ["GITHUB_SERVER_URL"].rstrip("/")
    run_id = os.environ["GITHUB_RUN_ID"]
    if not weekly_context():
        raise RuntimeError("weekly write is allowed only from the main schedule")
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo) or not re.fullmatch(r"[0-9a-f]{40}", base):
        raise RuntimeError("invalid GitHub repository or revision")
    if not run_id.isdecimal() or not server.startswith("https://"):
        raise RuntimeError("invalid GitHub run URL")
    if remote_sha("refs/heads/main") != base:
        raise RuntimeError("main advanced after this candidate was built; rerun before updating the draft")
    report = read_report(path)
    pr = lookup_pr(repo)
    tip = remote_sha(BRANCH_REF)
    if pr and pr["headRefOid"] != tip:
        raise RuntimeError("draft PR and weekly branch are out of sync")
    repo_url=f"{server}/{repo}"
    if tip:
        remote("fetch","--no-tags","origin",BRANCH_REF)
        if git("rev-parse","FETCH_HEAD")!=tip:
            raise RuntimeError("weekly branch moved while fetching")
        report_commit(tip)
    linked=verify_body(repo_url,pr,tip) if pr else None
    commit=update_branch(base,tip,report,run_id=run_id)
    if pr and linked==commit:
        url=pr["url"]
    else:
        provenance=original_run(commit)
        if provenance is None:
            raise RuntimeError("legacy report has no original run provenance; manual reconciliation required")
        body=make_body(report,repo_url,provenance,commit)
        url=finish_draft(repo,base,pr,commit,body)
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
        print(f"### [Weekly RU review draft]({url})\n\nNo candidate was published.", file=summary)
    print(url)


def publish_promotion_cap(path, base):
    """A separate report-only Draft PR; never write main or state on cap."""
    global BRANCH, BRANCH_REF, REPORT, TITLE, COMMIT_MESSAGE, MARKER
    if (os.environ.get("GITHUB_REF")!="refs/heads/main" or
            os.environ.get("GITHUB_EVENT_NAME") not in ("schedule","workflow_dispatch") or
            base!=os.environ.get("GITHUB_SHA") or remote_sha("refs/heads/main")!=base):
        raise RuntimeError("cap review is restricted to current trusted main")
    repo=os.environ["GITHUB_REPOSITORY"]
    if not re.fullmatch(r"[\w.-]+/[\w.-]+",repo):
        raise ValueError("invalid repository")
    with Path(path).open("rb") as handle:
        raw=handle.read(MAX_REPORT_BYTES+1)
    if len(raw)>MAX_REPORT_BYTES:
        raise ValueError("cap report too large")
    report=raw.decode("utf-8")
    if not report.startswith("# Auto-promotion review\n") or "Safety cap exceeded: True" not in report:
        raise ValueError("not a blocked promotion report")
    old=(BRANCH,BRANCH_REF,REPORT,TITLE,COMMIT_MESSAGE,MARKER)
    try:
        BRANCH="auto/promotion-cap-review"
        BRANCH_REF="refs/heads/"+BRANCH
        REPORT="reviews/auto-promotion-cap.md"
        TITLE="Review auto-promotion safety cap"
        COMMIT_MESSAGE="chore: refresh auto-promotion safety cap report"
        MARKER="<!-- geosite-auto-promotion-cap -->"
        pr=lookup_pr(repo)
        tip=remote_sha(BRANCH_REF)
        if pr and pr["headRefOid"]!=tip:
            raise RuntimeError("cap draft and report branch out of sync")
        if tip:
            remote("fetch","--no-tags","origin",BRANCH_REF)
            if git("rev-parse","FETCH_HEAD")!=tip:
                raise RuntimeError("cap report branch moved while fetching")
            report_commit(tip)
        repo_url=f"https://github.com/{repo}"
        linked=verify_body(repo_url,pr,tip,cap=True) if pr else None
        commit=update_branch(base,tip,report,run_id=os.environ.get("GITHUB_RUN_ID"))
        if pr and linked==commit:
            return pr["url"]
        return finish_draft(repo,base,pr,commit,make_cap_body(report,repo_url,commit))
    finally:
        BRANCH,BRANCH_REF,REPORT,TITLE,COMMIT_MESSAGE,MARKER=old


if __name__ == "__main__":
    try:
        publish(sys.argv[1])
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as error:
        print(f"Weekly Draft PR not updated: {error}", file=sys.stderr)
        sys.exit(1)
