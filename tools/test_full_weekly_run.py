import unittest
from datetime import date,timedelta
from weekly_run import legacy_cycle_date as cycle_date,manual_full,weekly_context,ANCHOR
from domain_verification_state import update,empty
from test_domain_verification_state import report,registry
from domain_verification_state import verified_cycle

class FullWeeklyTest(unittest.TestCase):
    def test_context_and_anchor(self):
        env={"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":"refs/heads/main","FULL_WEEKLY_RUN":"true"}
        self.assertTrue(manual_full(env));self.assertTrue(weekly_context(env))
        for event in ("push","pull_request"):
            self.assertFalse(weekly_context(dict(env,GITHUB_EVENT_NAME=event)))
        self.assertFalse(weekly_context(dict(env,GITHUB_REF="refs/heads/feature")))
        self.assertFalse(weekly_context(dict(env,FULL_WEEKLY_RUN="false")))
        self.assertEqual(cycle_date(date(2026,12,5),True),ANCHOR)
        self.assertEqual(cycle_date(ANCHOR),ANCHOR)
        self.assertEqual(cycle_date(date(2026,12,12),True),ANCHOR)
        with self.assertRaises(ValueError):cycle_date(date(2026,12,4),True)
    def test_early_record_replaced_without_extra_credit(self):
        success={"1":"ALIVE_RU","2":"ALIVE_RU"}
        raw=report(ANCHOR,1,success,"weekly_delta")
        raw.update(event="workflow_dispatch",full_weekly_run=True)
        raw["rows"][0]["last_checked_at"]="2026-12-05T15:00:00Z"
        s,_=update(empty(),raw,registry("registered"))
        row=s["domains"]["example.com"]
        self.assertTrue(row["early_rehearsal"])
        self.assertEqual(row["consecutive_success_cycles"],1)
        self.assertFalse(verified_cycle(row["success_receipts"][0],{"ALIVE_RU"},True))
        again,changed=update(s,raw,registry("registered"))
        self.assertEqual(again,s);self.assertEqual(changed,[])
        later=report(ANCHOR,2,{"1":"UNKNOWN","2":"UNKNOWN"},"weekly_delta")
        s,_=update(s,later,registry("registered"))
        row=s["domains"]["example.com"]
        self.assertNotIn("early_rehearsal",row)
        self.assertEqual(row["consecutive_success_cycles"],0)
        self.assertEqual(row["consecutive_failure_cycles"],1)
        self.assertEqual(row["last_run_id"],"2")
    def test_ordinary_manual_report_rejected(self):
        raw=report(ANCHOR,1,{"1":"UNKNOWN","2":"UNKNOWN"})
        raw["event"]="workflow_dispatch"
        with self.assertRaises(ValueError):update(empty(),raw,registry("registered"))
