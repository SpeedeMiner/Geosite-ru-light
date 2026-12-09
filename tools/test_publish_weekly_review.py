import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import publish_weekly_review as weekly


REPORT = """# Semantic comparison: release DAT vs candidate

| Category | Release rules | Candidate rules | Newly covered rules | No longer covered rules |
|---|---:|---:|---:|---:|
| RU | 10 | 11 | 1 | 0 |

## RU — added effective rules (1)

- `domain:example.net`
"""


class ReviewWriterTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        upstream = root / "remote.git"
        self.run_git(root, "init", "--bare", str(upstream))
        checkout = root / "checkout"
        self.run_git(root, "init", "-b", "main", str(checkout))
        original = Path.cwd()
        self.addCleanup(os.chdir, original)
        os.chdir(checkout)
        weekly.git("config", "user.name", "Test Maintainer")
        weekly.git("config", "user.email", "maintainer@example.net")
        weekly.git("remote", "add", "origin", str(upstream))
        self.commit_main("base source")
        self.report = root / "report.md"
        self.report.write_text(REPORT, encoding="utf-8")
        self.summary = root / "summary.md"
        self.env = dict(
            GITHUB_REPOSITORY="Owner/Repo", GITHUB_SERVER_URL="https://github.com",
            GITHUB_SHA=weekly.git("rev-parse", "HEAD"), GITHUB_RUN_ID="42",
            GITHUB_STEP_SUMMARY=str(self.summary),
            GITHUB_EVENT_NAME="schedule", GITHUB_REF="refs/heads/main",
        )
        self.pr = None
        self.requests = []
        mock = patch.object(weekly, "gh", side_effect=self.mock_gh)
        mock.start()
        self.addCleanup(mock.stop)

    @staticmethod
    def run_git(cwd, *args):
        subprocess.run(["git", *args], cwd=cwd, capture_output=True, check=True)

    def commit_main(self, text):
        Path("data.txt").write_text(text, encoding="utf-8")
        weekly.git("add", "data.txt")
        weekly.git("commit", "-m", text)
        weekly.git("push", "origin", "main")

    def mock_gh(self, *args, input_text=None):
        self.requests.append(args[:3] if args[0] == "api" else args[:2])
        if args[:3] == ("api", "--method", "GET"):
            if not self.pr:
                return "[]"
            return json.dumps([dict(self.pr, head={
                "sha": weekly.remote_sha(weekly.BRANCH_REF),
                "repo": {"full_name": "Owner/Repo"}, "ref": weekly.BRANCH,
            })])
        if args[:2] == ("pr", "create"):
            self.assertIn("--draft", args)
            self.assertIn("--body-file", args)
            self.pr = dict(number=1, draft=True, body=input_text,
                           html_url="https://github.com/Owner/Repo/pull/1",
                           user={"login": "github-actions[bot]"})
            return self.pr["html_url"]
        if args[:3] == ("api", "--method", "PATCH"):
            self.assertEqual(args[3], "repos/Owner/Repo/pulls/1")
            self.pr["body"] = json.loads(input_text)["body"]
            return ""
        self.fail(f"unexpected request: {args}")

    def publish(self):
        with patch.dict(os.environ, self.env), contextlib.redirect_stdout(io.StringIO()):
            weekly.publish(self.report)
        return weekly.remote_sha(weekly.BRANCH_REF)

    def test_create_update_and_reuse_only_report_commit(self):
        first = self.publish()
        base = self.env["GITHUB_SHA"]
        self.assertEqual(weekly.git("diff", "--name-only", base, first), weekly.REPORT)
        self.assertEqual(weekly.git("show", f"{first}:{weekly.REPORT}"), REPORT.strip())
        self.assertIn(REPORT, self.pr["body"])
        self.assertIn("actions/runs/42", self.pr["body"])
        self.assertEqual(self.publish(), first)
        self.assertNotIn(("api", "--method", "PATCH"), self.requests)

        self.commit_main("changed source")
        self.env["GITHUB_SHA"] = weekly.git("rev-parse", "HEAD")
        self.env["GITHUB_RUN_ID"] = "43"
        self.report.write_text(REPORT.replace("example.net", "different.example.net"), encoding="utf-8")
        second = self.publish()
        self.assertNotEqual(first, second)
        self.assertEqual(weekly.git("rev-parse", f"{second}^1"), self.env["GITHUB_SHA"])
        self.assertEqual(weekly.git("rev-parse", f"{second}^2"), first)
        self.assertEqual(weekly.git("diff", "--name-only", self.env["GITHUB_SHA"], second), weekly.REPORT)
        self.assertEqual(self.requests.count(("pr", "create")), 1)
        self.assertEqual(self.requests.count(("api", "--method", "PATCH")), 1)
        self.assertIn("different.example.net", self.pr["body"])
        self.assertIn("actions/runs/43", self.pr["body"])

    def test_unchanged_delta_across_daily_main_updates_is_noop(self):
        first=self.publish()
        body=self.pr["body"]
        self.commit_main("unrelated next day source change")
        self.env["GITHUB_SHA"]=weekly.git("rev-parse","HEAD")
        self.env["GITHUB_RUN_ID"]="99"
        self.assertEqual(self.publish(),first)
        self.assertEqual(self.pr["body"],body)
        self.assertEqual(self.requests.count(("pr","create")),1)
        self.assertNotIn(("api","--method","PATCH"),self.requests)

    def test_human_changes_and_non_schedule_do_not_mutate(self):
        first = self.publish()
        self.pr["draft"] = False
        with self.assertRaisesRegex(RuntimeError, "automation-managed"):
            self.publish()
        self.assertEqual(weekly.remote_sha(weekly.BRANCH_REF), first)
        self.pr["draft"] = True

        weekly.git("switch", "-c", "human", first)
        Path("unexpected.txt").write_text("manual change", encoding="utf-8")
        weekly.git("add", "unexpected.txt")
        weekly.git("commit", "-m", "human edit")
        weekly.git("push", "origin", f"HEAD:{weekly.BRANCH_REF}")
        human = weekly.remote_sha(weekly.BRANCH_REF)
        with self.assertRaisesRegex(RuntimeError, "human commit"):
            self.publish()
        self.assertEqual(weekly.remote_sha(weekly.BRANCH_REF), human)

        self.env["GITHUB_EVENT_NAME"] = "pull_request"
        with self.assertRaisesRegex(RuntimeError, "main schedule"):
            self.publish()

    def test_stale_main_does_not_create_branch(self):
        self.commit_main("newer upstream")
        with self.assertRaisesRegex(RuntimeError, "main advanced"):
            self.publish()
        self.assertIsNone(weekly.remote_sha(weekly.BRANCH_REF))
        self.assertEqual(self.requests, [])

    def test_wait_accepts_only_expected_old_and_new_sha(self):
        before = dict(number=1, body="unchanged", headRefOid="old")
        after = dict(before, headRefOid="new")
        sleeps = []
        with patch.object(weekly, "lookup_pr", side_effect=[before, before, after]), \
                patch.object(weekly, "remote_sha", return_value="new"):
            weekly.wait_for_draft_head("Owner/Repo", before, "new", sleeps.append)
        self.assertEqual(sleeps, [1, 2])

        for unsafe in (None, dict(after, number=2), dict(after, body="edited"),
                       dict(after, headRefOid="unexpected")):
            with patch.object(weekly, "lookup_pr", return_value=unsafe):
                with self.assertRaisesRegex(RuntimeError, "draft PR changed"):
                    weekly.wait_for_draft_head("Owner/Repo", before, "new", self.fail)

        with patch.object(weekly, "lookup_pr", return_value=before):
            sleeps.clear()
            with self.assertRaisesRegex(RuntimeError, "has not refreshed"):
                weekly.wait_for_draft_head("Owner/Repo", before, "new", sleeps.append)
            self.assertEqual(sleeps, [1, 2, 4, 8])

        with patch.object(weekly, "lookup_pr", return_value=after), \
                patch.object(weekly, "remote_sha", return_value="human"):
            with self.assertRaisesRegex(RuntimeError, "branch moved"):
                weekly.wait_for_draft_head("Owner/Repo", before, "new", self.fail)

    def test_long_body_is_bounded_and_links_full_report(self):
        report = REPORT + "- repeated detail\n" * 10000
        body = weekly.make_body(report, "https://github.com/Owner/Repo", "42", "a" * 40)
        self.assertLessEqual(len(body), weekly.MAX_BODY_CHARS)
        self.assertIn("Excerpt only", body)
        self.assertIn("| RU | 10 | 11 | 1 | 0 |", body)
        self.assertIn("https://github.com/Owner/Repo/blob/" + "a" * 40 + "/" + weekly.REPORT, body)

    def test_interrupted_patch_recovers_original_run_without_new_commit(self):
        first=self.publish()
        old_body=self.pr["body"]
        self.env["GITHUB_RUN_ID"]="43"
        self.report.write_text(REPORT.replace("example.net","new.example.net"))
        original=self.mock_gh
        def fail_patch(*args,input_text=None):
            if args[:3]==("api","--method","PATCH"):
                raise RuntimeError("interrupted PATCH")
            return original(*args,input_text=input_text)
        with patch.object(weekly,"gh",side_effect=fail_patch):
            with self.assertRaisesRegex(RuntimeError,"interrupted PATCH"):
                self.publish()
        tip=weekly.remote_sha(weekly.BRANCH_REF)
        self.assertNotEqual(first,tip)
        self.assertEqual(self.pr["body"],old_body)
        self.env["GITHUB_RUN_ID"]="44"
        self.assertEqual(self.publish(),tip)
        self.assertIn("actions/runs/43",self.pr["body"])
        self.assertNotIn("actions/runs/44",self.pr["body"])
        self.assertIn(f"/blob/{tip}/",self.pr["body"])

    def test_interrupted_create_recovers_original_run(self):
        original=self.mock_gh
        def fail_create(*args,input_text=None):
            if args[:2]==("pr","create"):
                raise RuntimeError("interrupted create")
            return original(*args,input_text=input_text)
        with patch.object(weekly,"gh",side_effect=fail_create):
            with self.assertRaisesRegex(RuntimeError,"interrupted create"):
                self.publish()
        tip=weekly.remote_sha(weekly.BRANCH_REF)
        self.assertIsNone(self.pr)
        self.env["GITHUB_RUN_ID"]="99"
        self.assertEqual(self.publish(),tip)
        self.assertIn("actions/runs/42",self.pr["body"])

    def test_lost_patch_response_does_not_repeat_update(self):
        self.publish()
        self.report.write_text(REPORT.replace("example.net","new.example.net"))
        self.env["GITHUB_RUN_ID"]="43"
        original=self.mock_gh
        def lost_reply(*args,input_text=None):
            result=original(*args,input_text=input_text)
            if args[:3]==("api","--method","PATCH"):
                raise RuntimeError("lost PATCH response")
            return result
        with patch.object(weekly,"gh",side_effect=lost_reply):
            with self.assertRaisesRegex(RuntimeError,"lost PATCH response"):
                self.publish()
        tip=weekly.remote_sha(weekly.BRANCH_REF)
        self.assertEqual(self.publish(),tip)
        self.assertEqual(self.requests.count(("api","--method","PATCH")),1)

    def test_manual_body_edit_blocks_before_branch_update(self):
        first=self.publish()
        self.pr["body"]+="\nMaintainer: do not update this report.\n"
        edited=self.pr["body"]
        self.report.write_text(REPORT.replace("example.net","new.example.net"))
        with self.assertRaisesRegex(RuntimeError,"manual edits"):
            self.publish()
        self.assertEqual(weekly.remote_sha(weekly.BRANCH_REF),first)
        self.assertEqual(self.pr["body"],edited)

    def test_changed_run_link_rejected_for_new_commit(self):
        first=self.publish()
        self.pr["body"]=self.pr["body"].replace("actions/runs/42","actions/runs/999")
        with self.assertRaisesRegex(RuntimeError,"run provenance changed"):
            self.publish()
        self.assertEqual(weekly.remote_sha(weekly.BRANCH_REF),first)

    def test_legacy_orphan_requires_manual_provenance(self):
        tip=weekly.update_branch(self.env["GITHUB_SHA"],None,REPORT)
        with self.assertRaisesRegex(RuntimeError,"legacy report has no original run provenance"):
            self.publish()
        self.assertEqual(weekly.remote_sha(weekly.BRANCH_REF),tip)
        self.assertIsNone(self.pr)

    def test_legacy_generated_body_still_reused(self):
        tip=weekly.update_branch(self.env["GITHUB_SHA"],None,REPORT)
        self.pr=dict(number=1,draft=True,
            body=weekly.make_body(REPORT,"https://github.com/Owner/Repo","7",tip),
            html_url="https://github.com/Owner/Repo/pull/1",
            user={"login":"github-actions[bot]"})
        self.assertEqual(self.publish(),tip)
        self.assertIn("actions/runs/7",self.pr["body"])

    def test_cap_review_manual_body_edit_protected(self):
        self.report.write_text("# Auto-promotion review\n\nSafety cap exceeded: True\n")
        with patch.dict(os.environ,self.env):
            weekly.publish_promotion_cap(self.report,self.env["GITHUB_SHA"])
            ref="refs/heads/auto/promotion-cap-review"
            tip=weekly.remote_sha(ref)
            self.pr["body"]+="\nMaintainer note.\n"
            self.report.write_text("# Auto-promotion review\n\nSafety cap exceeded: True\nChanged\n")
            with self.assertRaisesRegex(RuntimeError,"manual edits"):
                weekly.publish_promotion_cap(self.report,self.env["GITHUB_SHA"])
            self.assertEqual(weekly.remote_sha(ref),tip)


if __name__ == "__main__":
    unittest.main()
