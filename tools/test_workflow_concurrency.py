"""Static regression contract for the workflow-level concurrency boundary.

GitHub interprets the expression and enforces the queue. These tests check
the declared configuration, not the service's scheduler implementation.
"""
import re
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
        # The parking audit is read-only; the historical launcher was removed.
        # New workflow files must explicitly review this invariant.
        paths = ROOT / ".github/workflows"
        self.assertEqual(
            {p.name for p in paths.iterdir() if p.suffix in (".yml", ".yaml")},
            {"audit-health.yml", "blank.yml", "discover-candidates.yml",
             "discover-rustore.yml",
             "domain-parking-audit.yml", "schedule-watchdog.yml",
             "source-lock-proposal.yml", "publication-guard-regression.yml",
             "registration-regression.yml", "locked-inputs-cas.yml"},
        )
        audit_health = (paths / "audit-health.yml").read_text(encoding="utf-8")
        self.assertIn("persist-credentials: false", audit_health)
        self.assertIn("PR_BRANCH: auto/audit-health", audit_health)
        self.assertNotIn("gh workflow run", audit_health)
        self.assertNotIn(PRODUCTION, audit_health)
        self.assertNotIn("pull_request_target:", audit_health)
        self.assertNotIn("refs/heads/main", audit_health)
        self.assertNotIn("HEAD:main", audit_health)
        discover = (paths / "discover-candidates.yml").read_text(encoding="utf-8")
        self.assertIn("persist-credentials: false", discover)
        self.assertIn("PR_BRANCH: auto/discover-candidates", discover)
        self.assertNotIn("gh workflow run", discover)
        self.assertNotIn(PRODUCTION, discover)
        self.assertNotIn("pull_request_target:", discover)
        self.assertNotIn("automation/domain-verification-state", discover)
        self.assertNotIn("refs/heads/main", discover)
        discover_rustore = (paths / "discover-rustore.yml").read_text(encoding="utf-8")
        self.assertIn("persist-credentials: false", discover_rustore)
        self.assertIn("group: discover-rustore", discover_rustore)
        self.assertNotIn("gh workflow run", discover_rustore)
        self.assertNotIn(PRODUCTION, discover_rustore)
        self.assertNotIn("pull_request_target:", discover_rustore)
        self.assertNotIn("automation/domain-verification-state", discover_rustore)
        self.assertNotIn("refs/heads/main", discover_rustore)
        for name in ("schedule-watchdog.yml","source-lock-proposal.yml","publication-guard-regression.yml","registration-regression.yml"):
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
        parking = (paths / "domain-parking-audit.yml").read_text(encoding="utf-8")
        self.assertRegex(parking, r"(?m)^permissions:\n  contents: read$")
        self.assertNotRegex(parking, r"(?m)^\s+(contents|actions|issues|pull-requests): write$")

    def test_live_parking_audit_is_scoped_to_parking_changes(self):
        parking = (ROOT / ".github/workflows/domain-parking-audit.yml").read_text(encoding="utf-8")
        paths = re.search(r"(?m)^    paths:\n((?:      - .+\n)+)", parking)[1]
        self.assertEqual(set(re.findall(r"      - '([^']+)'", paths)), {
            "tools/audit_domain_parking.py", "tools/test_audit_domain_parking.py",
            "tools/audit_parking_followup.py", "internal/ruretired/**",
            "tools/check_domain_registration.py", "tools/geosite-delta/registration_transport*.go",
            "tools/geosite-delta/registration_psl*.go",
            "tools/geosite-delta/public_suffix_list_idna2003.dat.gz.b64.*",
            "tools/geosite-delta/PUBLIC_SUFFIX_LIST_MPL-2.0.txt",
            "tools/geosite-delta/parking_audit*.go",
        })
        self.assertIn("\n  workflow_dispatch:\n", parking)
        guard = ("if: (github.event_name == 'pull_request' && "
                 "github.event.pull_request.head.repo.full_name == github.repository) || "
                 "(github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main')")
        self.assertEqual(parking.count(guard), 2)
        self.assertNotIn("continue-on-error:", parking)
        self.assertIn('"$RUNNER_TEMP/parking-registry/bin/python" tools/audit_parking_followup.py', parking)

    def test_source_attribution_artifact_is_skipped_only_when_scope_is_optional(self):
        workflow = (ROOT / ".github/workflows/blank.yml").read_text(encoding="utf-8")
        self.assertRegex(
            workflow,
            r"(?m)^      - name: Upload source attribution receipts\n"
            r"        if: .*steps\.attribution_scope\.outcome != 'success'.*"
            r"steps\.attribution_scope\.outputs\.required != 'false'.*\n"
            r"        uses: actions/upload-artifact@",
        )
        self.assertRegex(
            workflow,
            r"(?s)- name: Upload source attribution receipts.*?if-no-files-found: error",
        )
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
        self.assertIn('go run -mod=readonly ./tools/geosite-delta reviewed-tree release-verify data/geosite-inputs.lock.json "$CANDIDATE"',reader)
        self.assertIn("ref: ${{ github.sha }}",seed)
        self.assertIn("ref: ${{ github.sha }}",reader)
        for forbidden in ("git push","gh workflow run","--apply","publish_geosite",
                          "latest-optimized","automation/domain-verification-state",
                          PRODUCTION,"secrets.","write-all","pull_request_target"):
            self.assertNotIn(forbidden,workflow)
        self.assertFalse((ROOT / "tools/github_release_cas.py").exists())
        self.assertFalse((ROOT / "tools/geosite_input_archive.py").exists())
        self.assertIn('go run -mod=readonly ./tools/geosite-delta reviewed-tree release-seed data/geosite-inputs.lock.json "$CANDIDATE"',seed)
        seed_impl = (ROOT / "tools/geosite-delta/input_lock_release_seed.go").read_text()
        self.assertIn("requireReleaseCASWriter(os.Getenv)",seed_impl)
        self.assertIn("packAndPublishRelease(",seed_impl)
        pack = (ROOT / "tools/geosite-delta/input_lock_zip_write.go").read_text()
        self.assertIn("requireReleaseCASWriter(os.Getenv)",pack)
        self.assertIn("return publishReleaseSnapshot(snapshot, pack, work, raw)",pack)
        publish = (ROOT / "tools/geosite-delta/input_lock_release_publish.go").read_text()
        self.assertIn("requireReleaseCASWriter(os.Getenv)",publish)
        self.assertIn("ensureReleaseCAS(livePublicAPIStatus, releaseCASGH",publish)
        # Release creation now runs in Go; keep the isolation contract on
        # the actual transport as well as its Python caller.
        writer = (ROOT / "tools/geosite-delta/input_lock_release_inventory.go").read_text()
        self.assertRegex(writer, r'(?m)^\s*releaseCASTag\s*= "locked-inputs-cas"$')
        self.assertIn('"--prerelease", "--latest=false"',writer)
        for implementation in (writer, publish, seed_impl, pack):
            self.assertNotIn("latest-optimized",implementation)
            self.assertNotIn("git push",implementation)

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

if __name__ == "__main__":
    unittest.main()
