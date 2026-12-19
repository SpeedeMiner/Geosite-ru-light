"""Read-only research and permanent opt-in regression gates."""
import json
import os
import re
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

WORKFLOW=(Path(__file__).resolve().parents[1]/".github/workflows/blank.yml").read_text()

def job(name):
    return re.search(r"(?ms)^  "+name+r":\n(.*?)(?=^  [\w-]+:\n|\Z)",WORKFLOW).group(1)

class MaintenanceWorkflowTests(unittest.TestCase):
    def test_read_only_research(self):
        for name in ("official-endpoints","maintenance-dossier","maintenance-rehearsal"):
            body=job(name)
            self.assertIn("contents: read",body)
            self.assertNotIn("contents: write",body)
            self.assertNotIn("pull-requests: write",body)
            self.assertNotIn("GH_TOKEN:",body)
            self.assertIn("persist-credentials: false",body)
        self.assertIn("/tmp/geosite-delta attribution arpa",job("build"))
        self.assertIn("geosite-arpa-inventory-",job("build"))

    def test_remaining_dat_consumers_use_exact_checkout_decoder(self):
        for name in ("official-endpoints", "weekly-vpn-plan", "maintenance-rehearsal", "maintenance-dossier"):
            body=job(name)
            with self.subTest(job=name):
                self.assertEqual(body.count('go build -mod=readonly -o "$RUNNER_TEMP/geosite-delta"'),1)
                self.assertEqual(body.count('--dat-decoder "$RUNNER_TEMP/geosite-delta"'),1)
                self.assertLess(body.index("actions/setup-go@"),body.index("go build -mod=readonly"))
                self.assertLess(body.index("go build -mod=readonly"),body.index("--dat-decoder"))
                self.assertIn("go-version-file: go.mod",body)
        self.assertNotIn("actions/setup-go@",job("maintenance-draft"))

    def test_rehearsal_never_calls_writer(self):
        body=job("maintenance-rehearsal")
        self.assertIn("github.event_name == 'pull_request'",body)
        self.assertIn("rehearse_maintenance_dossier.py",body)
        self.assertIn("geosite-maintenance-rehearsal-",body)
        self.assertNotIn("publish_maintenance_prs.py publish",body)
        self.assertNotIn("git push",body)
        for suite in ("test_publish_weekly_review.py","test_workflow_concurrency.py","test_promotion_workflow.py","test_recovery_workflow.py"):
            self.assertNotIn(suite,body)
        self.assertIn("geosite-delta run-py-tests",job("build"))

    def test_writer_separate_schedule_only(self):
        body=job("maintenance-draft")
        self.assertIn("github.event_name == 'schedule'",body)
        self.assertIn("github.ref == 'refs/heads/main'",body)
        self.assertIn("needs.maintenance-dossier.result == 'success'",body)
        self.assertIn("publish_maintenance_prs.py publish",body)
        self.assertNotIn("git push",body)
        self.assertNotIn("gh pr merge",body)

    def test_nonblocking_jobs_report_required_step_outcomes(self):
        alert=job("schedule-alert")
        for name, output, step in (
            ("official-endpoints","collect_outcome","endpoint_upload"),
            ("maintenance-dossier","dossier_outcome","dossier_upload"),
            ("maintenance-draft","draft_outcome","publish_draft"),
        ):
            with self.subTest(job=name):
                body=job(name)
                self.assertIn(f"{output}: ${{{{ steps.{step}.outcome }}}}",body)
                self.assertIn(f"id: {step}",body)
                needs=re.search(r"^    needs: (.+)$",alert,re.M)[1]
                self.assertIn(name,needs)
                self.assertIn(f"needs.{name}.outputs.{output} != 'success'",alert)
                self.assertIn(f"needs.{name}.result == 'success'",alert)
        self.assertIn("needs.official-endpoints.outputs.collect_outcome == 'success'",job("weekly-vpn-plan"))
        self.assertIn("needs.maintenance-dossier.outputs.dossier_outcome == 'success'",job("maintenance-draft"))

    def test_legacy_head_refs_replaced_by_opt_in_labels(self):
        self.assertNotRegex(WORKFLOW,r"github\.head_ref\s*==")
        self.assertNotIn("GITHUB_HEAD_REF",WORKFLOW)
        for label in ("state-codec-test","pipeline-regression-test","pipeline-benchmark-test"):
            self.assertIn("contains(github.event.pull_request.labels.*.name, '"+label+"')",WORKFLOW)

    def test_empty_maintenance_dossier_does_not_call_writer(self):
        script=textwrap.dedent(job("maintenance-draft").split("        run: |\n",1)[1])
        dossier={"schema_version":1,"production_authorization":False,
                 "parking_candidates":[],"service_closed":{"candidates":[]},
                 "suffix_proposals":[],"weekly_hold_confirmed":[],
                 "official_endpoint_candidates":[],"weekly_hold_pending":[{"host":"hold.example"}]}
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); (root/"maintenance-dossier").mkdir()
            summary=root/"summary.md"
            env=dict(os.environ,GITHUB_STEP_SUMMARY=str(summary))
            stub='python3() { echo writer-called; }\n'
            def run():
                (root/"maintenance-dossier/maintenance.json").write_text(json.dumps(dossier))
                return subprocess.run(["bash","-c",stub+script],cwd=root,env=env,capture_output=True,text=True)
            result=run()
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertNotIn("writer-called",result.stdout)
            self.assertIn("no actionable candidates",summary.read_text())
            for key in ("parking_candidates","suffix_proposals","weekly_hold_confirmed","official_endpoint_candidates"):
                dossier[key]=[{}]
                result=run()
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertIn("writer-called",result.stdout)
                dossier[key]=[]
            dossier["service_closed"]["candidates"]=[{}]
            self.assertIn("writer-called",run().stdout)
            del dossier["parking_candidates"]
            result=run()
            self.assertNotEqual(result.returncode,0)
            self.assertNotIn("writer-called",result.stdout)

    def test_effective_plan_summary_distinguishes_zero_and_pending(self):
        script=next(line.strip() for line in job("weekly-vpn-plan").splitlines()
                    if line.strip().startswith("jq -r '\"Planned targets:"))
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); (root/"effective-plan").mkdir()
            summary=root/"summary.md"
            for targets,expected in (([],"Measured: 0"),([{}],"Measurements pending")):
                (root/"effective-plan/manifest.json").write_text(json.dumps(
                    {"targets":targets,"deferred_candidates":[{}],"research_queue":{"hold.example":{}}}))
                result=subprocess.run(["bash","-c",script],cwd=root,
                    env=dict(os.environ,GITHUB_STEP_SUMMARY=str(summary)),capture_output=True,text=True)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertIn(expected,summary.read_text())
                self.assertIn("deferred: 1; pending research: 1",summary.read_text())
                summary.unlink()

if __name__=="__main__":
    unittest.main()
