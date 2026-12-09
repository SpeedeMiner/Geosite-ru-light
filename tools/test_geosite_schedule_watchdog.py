"""Offline watchdog regression tests; never contact GitHub."""
from copy import deepcopy
from datetime import datetime, timezone
import unittest

from geosite_schedule_watchdog import observe, WORKFLOW_ID, WORKFLOW_PATH

NOW=datetime(2026,12,9,13,47,tzinfo=timezone.utc)


def run(id,day=9,hour=9,*,attempt=1,status="completed",conclusion="success"):
    created=f"2026-12-{day:02d}T{hour:02d}:14:04Z"
    return dict(id=id,workflow_id=WORKFLOW_ID,path=WORKFLOW_PATH,event="schedule",
                head_branch="main",head_sha="a"*40,run_attempt=attempt,
                created_at=created,run_started_at=created,
                updated_at=f"2026-12-{day:02d}T{hour:02d}:20:11Z",
                status=status,conclusion=conclusion)


def inventory(*runs):
    return dict(total_count=len(runs),workflow_runs=list(runs))


class WatchdogTest(unittest.TestCase):
    def test_observed_recent_history_and_late_success(self):
        report=observe(inventory(run(48268629337),run(48030688359,8),
                    run(47759479739,7,5,conclusion="failure")),NOW)
        self.assertEqual([x["observation"] for x in report["cycles"]],
                         ["run_failure","run_success","run_success"])
        self.assertEqual(report["cycles"][-1]["runs"][0]["creation_delay_seconds"],33244)
        self.assertEqual(report["cycles"][-1]["runs"][0]["elapsed_seconds"],367)
        self.assertEqual(report["cycles"][-1]["alerts"],["late_creation"])
        self.assertFalse(report["authorization"])
        self.assertFalse(report["delivery_verified"])

    def test_missing_after_grace_and_other_workflow(self):
        other=dict(run(1),workflow_id=123,path=".github/workflows/watchdog.yml")
        report=observe(inventory(other),NOW)
        self.assertEqual(report["cycles"][-1]["observation"],"not_observed")
        self.assertEqual(report["cycles"][-1]["alerts"],["no_schedule_run_observed"])
        early=NOW.replace(hour=11,minute=59)
        self.assertEqual(observe(inventory(),early)["cycles"][-1]["observation"],"within_grace")

    def test_duplicate_run_distinct_from_retry(self):
        one=run(1,attempt=3)
        self.assertEqual(observe(inventory(one),NOW)["cycles"][-1]["observation"],"run_success")
        two=run(2,conclusion="cancelled")
        cycle=observe(inventory(two,one),NOW)["cycles"][-1]
        self.assertEqual(cycle["observation"],"multiple_runs")
        self.assertEqual([x["id"] for x in cycle["runs"]],[1,2])
        self.assertIn("run_cancelled",cycle["alerts"])
        with self.assertRaisesRegex(ValueError,"duplicate API run identity"):
            observe(inventory(one,one),NOW)

    def test_queue_and_active_overdue(self):
        for status,want in (("queued","queued_overdue"),("in_progress","active_overdue"),
                            ("waiting","queued_overdue")):
            with self.subTest(status=status):
                cycle=observe(inventory(run(1,status=status,conclusion=None)),NOW)["cycles"][-1]
                self.assertEqual(cycle["observation"],want)
        recent=run(2,hour=13,status="in_progress",conclusion=None)
        self.assertEqual(observe(inventory(recent),NOW)["cycles"][-1]["observation"],"active")

    def test_incomplete_or_unexpected_scope_never_reports_missing(self):
        bad=inventory(run(1))
        bad["total_count"]=2
        with self.assertRaisesRegex(ValueError,"incomplete"):
            observe(bad,NOW)
        for mutation in (dict(event="push"),dict(head_branch="dev"),
                         dict(workflow_id=99),dict(path="wrong.yml"),
                         dict(head_sha="not-a-sha"),dict(status="unknown"),
                         dict(conclusion=None),dict(run_attempt=True),
                         dict(updated_at="2026-12-10T00:00:00Z"),
                         dict(created_at="2026-12-06T09:14:04Z")):
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):
                observe(inventory(dict(run(1),**mutation)),NOW)

    def test_exact_grace_and_late_threshold(self):
        self.assertEqual(observe(inventory(),NOW.replace(hour=12,minute=0))["cycles"][-1]["observation"],
                         "not_observed")
        early=run(1,hour=1)
        self.assertFalse(observe(inventory(early),NOW)["cycles"][-1]["runs"][0]["late"])
        late=run(1,hour=2)
        self.assertTrue(observe(inventory(late),NOW)["cycles"][-1]["runs"][0]["late"])
