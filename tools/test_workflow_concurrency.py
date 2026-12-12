"""Static regression contract for the workflow-level concurrency boundary.

GitHub interprets the expression and enforces the queue. These tests check
the declared configuration, not the service's scheduler implementation.
"""
import re
import subprocess
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github/workflows/blank.yml").read_text(encoding="utf-8")
PRODUCTION = "build-ultimate-light-ru-geosite"


class WorkflowConcurrencyTest(unittest.TestCase):
    def settings(self):
        block = re.search(r"^concurrency:\n((?:  [^\n]+\n)+)", WORKFLOW, re.M)[1]
        return dict(re.findall(r"^  ([\w-]+): (.+)$", block, re.M))

    def test_per_pr_group_and_unchanged_production_lock(self):
        group = self.settings()["group"]
        # Match the supported expression shape, including a numeric PR
        # identifier rather than a branch name supplied by the contributor.
        expected = (
            "${{ github.event_name == 'pull_request' && "
            "format('build-ultimate-light-ru-geosite-pr-{0}', "
            "github.event.pull_request.number) || "
            "'build-ultimate-light-ru-geosite' }}"
        )
        self.assertEqual(group, expected)

    def test_no_running_writer_is_cancelled_and_pending_queue_is_retained(self):
        settings = self.settings()
        self.assertEqual(settings["queue"], "max")
        self.assertEqual(settings["cancel-in-progress"], "false")

    def test_no_additional_direct_production_writer_workflow(self):
        # The historical launcher only dispatches blank.yml, where it acquires
        # the same production lock. The parking audit is read-only.
        # New workflow files must explicitly review this invariant.
        paths = ROOT / ".github/workflows"
        self.assertEqual(
            {p.name for p in paths.iterdir() if p.suffix in (".yml", ".yaml")},
            {"blank.yml", "domain-parking-audit.yml",
             "launch-weekly-rehearsal-2026-12-05.yml",
             "schedule-watchdog.yml", "source-lock-proposal.yml",
             "publication-guard-regression.yml", "registration-regression.yml", "p1-4-metrics-benchmark.yml",
             "discovery-cursor-replay.yml", "locked-inputs-cas.yml"},
        )
        for name in ("schedule-watchdog.yml","source-lock-proposal.yml","publication-guard-regression.yml","registration-regression.yml","p1-4-metrics-benchmark.yml","discovery-cursor-replay.yml"):
            observer=(paths/name).read_text(encoding="utf-8")
            self.assertRegex(observer,r"(?m)^permissions:\n  contents: read$")
            self.assertNotRegex(observer,r"(?m)^\s+\w[\w-]*: write$")
            self.assertNotIn("gh workflow run",observer)
            self.assertNotIn(PRODUCTION,observer)
            self.assertNotIn("pull_request_target:",observer)
        registry=(paths/"registration-regression.yml").read_text(encoding="utf-8")
        self.assertRegex(registry,r"(?m)^on:\n  pull_request:\n    branches: \[main\]$")
        self.assertNotRegex(registry,r"(?m)^  (push|schedule|workflow_dispatch):")
        self.assertIn("persist-credentials: false",registry)
        self.assertIn('git remote set-url origin "$work/remote.git"',registry)
        self.assertIn('--dry-run',registry)
        self.assertNotIn("git push",registry)
        self.assertNotIn("--apply",registry)
        self.assertIn('diff -u "$work/refs-before" "$work/refs-after"',registry)
        metrics=(paths/"p1-4-metrics-benchmark.yml").read_text(encoding="utf-8")
        self.assertRegex(metrics,r"(?m)^on:\n  pull_request:\n    branches: \[main\]$")
        self.assertNotRegex(metrics,r"(?m)^  (push|schedule|workflow_dispatch):")
        self.assertIn("persist-credentials: false",metrics)
        self.assertNotIn("git push",metrics)
        self.assertNotIn("--apply",metrics)
        self.assertNotIn("publish_geosite",metrics)
        replay=(paths/"discovery-cursor-replay.yml").read_text(encoding="utf-8")
        self.assertRegex(replay,r"(?m)^on:\n  pull_request:\n    branches: \[main\]$")
        self.assertRegex(replay,r"(?m)^permissions:\n  contents: read\n  actions: read$")
        self.assertNotRegex(replay,r"(?m)^  (push|schedule|workflow_dispatch|workflow_call|pull_request_target):")
        self.assertEqual(replay.count("persist-credentials: false"),2)
        self.assertIn("github.event.pull_request.head.repo.full_name == github.repository",replay)
        self.assertIn("github.head_ref == 'feat/p2-1-discovery-graph-and-regional-seeds'",replay)
        self.assertIn("p2-1-isolated-cursor-",replay)
        self.assertIn("steps.cursor.outputs.artifact-id",replay)
        self.assertIn("needs.first-cycle.outputs.artifact_id",replay)
        self.assertIn('python3 tools/discovery_cursor_artifact.py',replay)
        for forbidden in ("git push","gh release","--apply","publish_geosite",
                          "name: geosite-discovery-state","automation/domain-verification-state",
                          "secrets.","write-all"):
            self.assertNotIn(forbidden,replay)
        parking = (paths / "domain-parking-audit.yml").read_text(encoding="utf-8")
        self.assertRegex(parking, r"(?m)^permissions:\n  contents: read$")
        self.assertNotRegex(parking, r"(?m)^\s+(contents|actions|issues|pull-requests): write$")
        launcher = (paths / "launch-weekly-rehearsal-2026-12-05.yml").read_text(encoding="utf-8")
        self.assertIn("gh workflow run blank.yml", launcher)
        self.assertNotRegex(launcher, r"(?m)^\s+(contents|issues|pull-requests): write$")

    def test_release_cas_writer_is_manual_main_only_and_separate(self):
        workflow = (ROOT / ".github/workflows/locked-inputs-cas.yml").read_text()
        self.assertRegex(workflow,r"(?m)^on:\n  workflow_dispatch:$")
        self.assertNotRegex(workflow,r"(?m)^  (push|schedule|pull_request|workflow_call|pull_request_target|release):")
        self.assertRegex(workflow,r"(?m)^permissions:\n  contents: read$")
        self.assertRegex(workflow,r"(?m)^concurrency:\n  group: locked-inputs-cas-writer\n  cancel-in-progress: false$")
        seed, reader = workflow.split("  verify:\n",1)
        guard = ("github.event_name == 'workflow_dispatch' && "
                 "github.ref == 'refs/heads/main' && "
                 "github.repository == 'SpeedeMiner/Geosite-ru-light'")
        self.assertIn(guard,seed)
        self.assertIn(guard,reader)
        self.assertRegex(seed,r"(?m)^    permissions:\n      contents: write$")
        self.assertRegex(reader,r"(?m)^    permissions:\n      contents: read$")
        self.assertEqual(workflow.count("contents: write"),1)
        self.assertEqual(workflow.count("persist-credentials: false"),2)
        self.assertIn("GH_TOKEN: ${{ github.token }}",seed)
        self.assertNotIn("GH_TOKEN",reader)
        self.assertIn("needs: seed",reader)
        self.assertIn("python3 tools/github_release_cas.py --verify-only",reader)
        self.assertIn("ref: ${{ github.sha }}",seed)
        self.assertIn("ref: ${{ github.sha }}",reader)
        for forbidden in ("git push","gh workflow run","--apply","publish_geosite",
                          "latest-optimized","automation/domain-verification-state",
                          PRODUCTION,"secrets.","write-all","pull_request_target"):
            self.assertNotIn(forbidden,workflow)
        transport = (ROOT / "tools/github_release_cas.py").read_text()
        self.assertIn('TAG = "locked-inputs-cas"',transport)
        self.assertIn('"--prerelease", "--latest=false"',transport)
        self.assertNotIn("latest-optimized",transport)
        self.assertNotIn("git push",transport)

    def test_cycle_metrics_is_observational(self):
        block=WORKFLOW.split("  pipeline-metrics:\n",1)[1].split("  schedule-alert:\n",1)[0]
        self.assertIn("github.ref == 'refs/heads/main'",block)
        self.assertIn("github.event_name == 'schedule'",block)
        self.assertIn("needs.weekly-vpn-quarantine.result == 'success'",block)
        self.assertIn("needs.auto-promotion.result == 'success'",block)
        self.assertIn("continue-on-error: true",block)
        self.assertIn("persist-credentials: false",block)
        self.assertIn("contents: read",block)
        self.assertIn("actions: read",block)
        self.assertNotRegex(block,r"(?m)^\s+\w[\w-]*: write$")
        for forbidden in ("git push","gh workflow run","--apply","publish_geosite"):
            self.assertNotIn(forbidden,block)

    def test_one_time_launcher_shell_syntax(self):
        launcher=(ROOT / ".github/workflows/launch-weekly-rehearsal-2026-12-05.yml").read_text()
        script=textwrap.dedent(launcher.split("        run: |\n",1)[1])
        self.assertTrue(all(not line or line.startswith("          ") for line in
                            launcher.split("        run: |\n",1)[1].splitlines()))
        result=subprocess.run(["bash","-n"],input=script,text=True,capture_output=True)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn("completed:success",script)
        self.assertIn("promotion-active",script)
        self.assertIn("full_weekly_run=true",script)


if __name__ == "__main__":
    unittest.main()
