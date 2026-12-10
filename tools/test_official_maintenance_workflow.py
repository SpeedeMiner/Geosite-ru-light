"""Read-only research and permanent opt-in regression gates."""
import re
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
        self.assertIn("audit_arpa_inventory.py",job("build"))
        self.assertIn("geosite-arpa-inventory-",job("build"))

    def test_rehearsal_never_calls_writer(self):
        body=job("maintenance-rehearsal")
        self.assertIn("github.event_name == 'pull_request'",body)
        self.assertIn("rehearse_maintenance_dossier.py",body)
        self.assertIn("geosite-maintenance-rehearsal-",body)
        self.assertNotIn("publish_maintenance_prs.py publish",body)
        self.assertNotIn("git push",body)
        for suite in ("test_publish_weekly_review.py","test_workflow_concurrency.py","test_promotion_workflow.py","test_recovery_workflow.py"):
            self.assertIn(suite,body)

    def test_writer_separate_schedule_only(self):
        body=job("maintenance-draft")
        self.assertIn("github.event_name == 'schedule'",body)
        self.assertIn("github.ref == 'refs/heads/main'",body)
        self.assertIn("needs.maintenance-dossier.result == 'success'",body)
        self.assertIn("publish_maintenance_prs.py publish",body)
        self.assertNotIn("git push",body)
        self.assertNotIn("gh pr merge",body)

    def test_legacy_head_refs_replaced_by_opt_in_labels(self):
        self.assertNotRegex(WORKFLOW,r"github\.head_ref[^\n]*(?:feat/r7-|perf/r8-|integration/r10-)")
        for label in ("state-codec-test","pipeline-regression-test","pipeline-benchmark-test"):
            self.assertIn("contains(github.event.pull_request.labels.*.name, '"+label+"')",WORKFLOW)

if __name__=="__main__":
    unittest.main()
