"""Static recovery lane contract; GitHub runtime semantics are tested separately."""
import re
import os
import subprocess
import textwrap
import unittest
from pathlib import Path

WORKFLOW=(Path(__file__).resolve().parents[1]/".github/workflows/blank.yml").read_text()


def job(name):
    return re.search(rf"^  {name}:\n(.*?)(?=^  [\w-]+:|\Z)", WORKFLOW, re.M|re.S)[1]


class RecoveryWorkflowTests(unittest.TestCase):
    def test_go_cache_restored_before_promotion_guard(self):
        build = job("build")
        setup = build.index("- name: Setup Go\n")
        guard = build.index("- name: Refuse production run while promotion is unfinished\n")
        compile_tool = build.index("- name: Compile shared GeoSite delta tool\n")
        self.assertLess(setup, guard)
        self.assertLess(guard, compile_tool)
        self.assertIn("cache-dependency-path: go.sum", build[setup:guard])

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
        pending={"publish","post-publish","publication-check","corporate-audit","official-endpoints","weekly-vpn-plan","weekly-vpn-reserve","weekly-vpn-kit",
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

    def test_publication_disposition_shell_contract(self):
        check=job("publication-check")
        self.assertIn("!cancelled()",check)
        self.assertIn("needs.build.result == 'success'",check)
        self.assertIn("needs.publication-check.result == 'success'",job("auto-promotion"))
        script=textwrap.dedent(check.split("        run: |\n",1)[1])
        for allowed, identical, publish, delivery, ok in (
            ("true","false","success","success",True),
            ("true","true","skipped","skipped",True),
            ("false","","skipped","skipped",True),
            ("true","false","skipped","skipped",False),
            ("true","","skipped","skipped",False),
            ("","","skipped","skipped",False),
            ("false","true","skipped","skipped",False),
            ("true","false","success","skipped",False),
            ("true","false","failure","skipped",False),
        ):
            with self.subTest(allowed=allowed,identical=identical,publish=publish,delivery=delivery):
                result=subprocess.run(["bash","-c",script],env=dict(os.environ,ALLOWED=allowed,
                    IDENTICAL=identical,PUBLISH_RESULT=publish,DELIVERY_RESULT=delivery),
                    capture_output=True,text=True)
                self.assertEqual(result.returncode==0,ok,result.stdout+result.stderr)
