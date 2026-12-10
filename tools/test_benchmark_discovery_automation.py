import unittest
from pathlib import Path
from benchmark_discovery_automation import replay, network_plan, network_evaluate

ROOT=Path(__file__).resolve().parents[1]
FIXTURE=ROOT/"tools/fixtures/discovery-automation-replay-v1.json"

class ReplayTests(unittest.TestCase):
    def test_reproducible_offline(self):
        report=replay(ROOT,ROOT,FIXTURE,5,require_baseline=False)
        self.assertEqual(report["repetitions"],5)
        self.assertEqual([p["order"] for p in report["pairs"]],[["old","new"],["new","old"],["old","new"],["new","old"],["old","new"]])
        old=report["results"]["old"]; new=report["results"]["new"]
        self.assertEqual(old["hosts"],new["hosts"])
        self.assertLess(new["state_bytes"],old["state_bytes"])
        self.assertFalse(report["network"])

    def test_fixed_strata_and_missing_counters(self):
        inventory=[dict(host="a.example.net",stratum="parked",parked=True),
                   dict(host="b.example.net",stratum="active",parked=False)]
        plan=network_plan(inventory,"seed",1)
        self.assertEqual(plan,network_plan(list(reversed(inventory)),"seed",1))
        row=dict(sample_sha256=plan["sample_sha256"],rows=[dict(host=r["host"],parked=r["parked"]) for r in inventory])
        result=network_evaluate(plan,{"old":[row,row],"new":[row,row]})
        self.assertEqual(result["results"]["new"]["precision"]["value"],1)
        self.assertEqual(result["results"]["new"]["operation_counts"]["dns"],"NOT_INSTRUMENTED")
