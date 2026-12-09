"""Static recovery lane contract; GitHub runtime semantics are tested separately."""
import re
import unittest
from pathlib import Path

WORKFLOW=(Path(__file__).resolve().parents[1]/".github/workflows/blank.yml").read_text()


def job(name):
    return re.search(rf"^  {name}:\n(.*?)(?=^  [\w-]+:|\Z)", WORKFLOW, re.M|re.S)[1]


class RecoveryWorkflowTests(unittest.TestCase):
    def test_recovery_requires_explicit_main_dispatch_and_skips_build(self):
        condition="github.event_name == 'workflow_dispatch' && inputs.recovery_transaction != ''"
        self.assertIn("if: (github.ref == 'refs/heads/main' || github.event_name == 'pull_request') && !("+condition+")",job("build"))
        recovery=job("recovery")
        self.assertIn("if: github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' && inputs.recovery_transaction != ''",recovery)
        self.assertIn("contents: write",recovery)
        self.assertIn("persist-credentials: false",recovery)
        self.assertIn("ref: \${{ github.sha }}".replace("\\",""),recovery)
        self.assertIn('recover --transaction-id "$RECOVERY_TRANSACTION_ID"',recovery)
        self.assertNotIn("needs:",recovery)
        self.assertNotIn("actions/download-artifact",recovery)
        self.assertNotIn("go build",recovery)

    def test_normal_jobs_depend_on_build_or_its_descendants(self):
        reachable={"build"}
        pending={"publish","post-publish","corporate-audit","weekly-vpn-plan",
                 "weekly-vpn-measure","weekly-vpn-collect","weekly-vpn-quarantine",
                 "weekly-review","auto-promotion"}
        while pending:
            ready=set()
            for name in pending:
                deps=re.search(r"(?m)^    needs: (.+)$",job(name))[1]
                names=set(re.findall(r"[\w-]+",deps))
                if names and names <= reachable:
                    ready.add(name)
            self.assertTrue(ready,"normal job without transitive build dependency")
            reachable.update(ready)
            pending-=ready
        self.assertIn("!(github.event_name == 'workflow_dispatch' && inputs.recovery_transaction != '')",job("schedule-alert"))
