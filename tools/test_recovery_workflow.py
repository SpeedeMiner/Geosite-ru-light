"""Static recovery lane contract; GitHub runtime semantics are tested separately."""
import re
import unittest
from pathlib import Path

WORKFLOW=(Path(__file__).resolve().parents[1]/".github/workflows/blank.yml").read_text()


def job(name):
    return re.search(rf"^  {name}:\n(.*?)(?=^  [\w-]+:|\Z)", WORKFLOW, re.M|re.S)[1]


class RecoveryWorkflowTests(unittest.TestCase):
    def test_recovery_exclusive_schedule_or_main_dispatch(self):
        recovery=job("recovery")
        build=job("build")
        self.assertIn("if: github.ref == 'refs/heads/main' && (github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && inputs.recovery_transaction != ''))",recovery)
        self.assertIn("needs: recovery",build)
        self.assertIn("!(github.event_name == 'workflow_dispatch' && inputs.recovery_transaction != '')",build)
        self.assertIn("github.event_name == 'schedule' && needs.recovery.result == 'success' && needs.recovery.outputs.disposition == 'idle'",build)
        self.assertIn("github.event_name != 'schedule' && needs.recovery.result == 'skipped'",build)
        self.assertIn("!cancelled()",build)
        self.assertIn("recover-scheduled",recovery)
        self.assertIn("id: recover",recovery)
        self.assertIn("needs: [recovery, build,",job("schedule-alert"))
        self.assertIn("contents: write",recovery)
        self.assertIn("persist-credentials: false",recovery)
        self.assertIn("ref: \${{ github.sha }}".replace("\\",""),recovery)
        self.assertIn('recover --transaction-id "$RECOVERY_TRANSACTION_ID"',recovery)
        self.assertNotIn("needs:",recovery)
        self.assertNotIn("actions/download-artifact",recovery)
        self.assertNotIn("go build",recovery)

    def test_normal_jobs_depend_on_build_or_its_descendants(self):
        reachable={"build"}
        pending={"publish","post-publish","corporate-audit","weekly-vpn-plan","weekly-vpn-kit",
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
