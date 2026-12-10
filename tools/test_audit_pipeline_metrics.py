import unittest
from datetime import datetime, timezone
from audit_pipeline_metrics import ratio,wilson,cohort_metrics,evaluate,NOT,NAMES
from pipeline_telemetry import Counters, combine

class MetricsTest(unittest.TestCase):
    def test_no_denominator_is_not_zero(self):
        self.assertEqual(ratio(0,0)["status"],NOT)
        self.assertIsNone(ratio(0,0)["value"])
        self.assertEqual(ratio(0,3)["value"],0)
        self.assertIsNone(wilson(0,0))
        lo,hi=wilson(5,10)
        self.assertAlmostEqual(lo,0.236593,places=5)
        self.assertAlmostEqual(hi,0.763407,places=5)

    def test_censored_cohorts(self):
        now=datetime(2026,12,10,tzinfo=timezone.utc)
        rows=[dict(host="old.example",first_seen_at="2026-11-01T00:00:00Z",first_seen_quality="observed"),
              dict(host="recent.example",first_seen_at="2026-12-09T00:00:00Z",first_seen_quality="observed"),
              dict(host="unknown.example",first_seen_at="2026-11-01T00:00:00Z",first_seen_quality="retained_only")]
        state={"domains":{"old.example":dict(quarantine_status="promoted",applied_commit="a"*40,applied_at="2026-11-02T00:00:00Z"),
                          "recent.example":dict(quarantine_status="promoted",applied_commit="b"*40,applied_at="2026-12-09T12:00:00Z")}}
        m=evaluate(state,cohort=rows,as_of=now)["metrics"]
        self.assertEqual(set(m),set(NAMES))
        c=m["Discovery-to-promotion conversion"]
        self.assertEqual((c["numerator"],c["denominator"],c["right_censored"],c["unknown_first_seen"]),(1,1,1,1))
        self.assertEqual(m["Time-to-promotion"]["n"],2)
        self.assertEqual(m["Time-to-discovery"]["status"],NOT)

    def test_real_calibration_and_review_denominators(self):
        import json
        from pathlib import Path
        from audit_pipeline_metrics import parking_calibration,error_rate,runner_minutes
        fixture=Path(__file__).resolve().parents[1]/"tests/fixtures/parking-calibration-set.json"
        p=parking_calibration(json.loads(fixture.read_text()))
        self.assertEqual(p["status"],"measured")
        self.assertIsNotNone(p["ci95_wilson"])
        rows=[dict(kind="promotion",operation_id="a",judgment="false"),
              dict(kind="promotion",operation_id="b",judgment="correct"),
              dict(kind="promotion",operation_id="c",judgment="unresolved")]
        self.assertEqual(error_rate(rows,"promotion")["value"],0.5)
        self.assertEqual(error_rate(rows,"promotion")["unresolved"],1)
        self.assertEqual(error_rate(rows,"retirement")["status"],NOT)
        job=dict(id=1,name="weekly-vpn-measure (0)",started_at="2026-12-10T00:00:00Z",
                 completed_at="2026-12-10T00:02:00Z",conclusion="success")
        self.assertEqual(runner_minutes(dict(total_count=1,jobs=[job])),2)
        self.assertIsNone(runner_minutes(dict(total_count=2,jobs=[job])))

    def test_missing_counts_and_manual_unresolved(self):
        now=datetime(2026,12,10,tzinfo=timezone.utc)
        state={"domains":{"a.example":dict(quarantine_status="promoted",applied_commit="a"),
                          "b.example":dict(quarantine_status="quarantined",manual_removal_review=True)},
               "research_queue":{"c.example":{}}}
        m=evaluate(state,as_of=now)["metrics"]
        self.assertEqual(m["Automation coverage"]["denominator"],3)
        self.assertEqual(m["Automation coverage"]["manual_review"],1)
        self.assertEqual(m["Automation coverage"]["unresolved"],1)
        self.assertEqual(m["Requests per verified domain"]["status"],NOT)
        counter=Counters()
        counter.add("dns")
        self.assertEqual(combine([counter.snapshot(),None])["dns"],NOT)
        self.assertEqual(combine([counter.snapshot(),counter.snapshot()])["dns"],2)

if __name__=="__main__":
    unittest.main()
