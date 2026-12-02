import json
import tempfile
import unittest
from pathlib import Path
from weekly_vpn_plan import make_plan, parse_delta, held_roots
from weekly_vpn_collect import collect

class WeeklyVPNTest(unittest.TestCase):
    def test_delta_and_held(self):
        report = "# Report\n## RU — added effective rules (2)\n\n- `full:example.com`\n- `domain:ru`\n\n## RU — no longer covered (0)\n"
        with tempfile.TemporaryDirectory() as tmp:
            plan = Path(tmp) / "plan"
            self.assertEqual(make_plan(report, ["held.example.net"], plan), [0])
            m = json.loads((plan / "manifest.json").read_text())
            self.assertEqual(len(m["targets"]), 2)
            self.assertEqual(m["skipped"], ["- `domain:ru`"])
            self.assertEqual(collect(plan, Path(tmp) / "results")["complete"], 0)
            shard = Path(tmp) / "results/weekly-vpn-shard-0"
            shard.mkdir(parents=True)
            records = []
            for row in m["targets"]:
                for asn in ("12389","8359"):
                    records.append(dict(host=row["host"],url=row["url"],type=row["type"],
                        vpn_asn=asn,vpn_exit_ip="8.8.8.8",vpn_country="RU",asn_conflict=False,
                        verified_by_sources=2,source_run=m["source_run"],source_sha=m["source_sha"],
                        source_attempt=m["source_attempt"],tls_verify_result=0,http=200,state="available"))
            p = shard / "vpnobratno-observations.jsonl"
            p.write_text("\n".join(json.dumps(r) for r in records))
            result = collect(plan, shard.parent)
            self.assertEqual(result["complete"], 2)
            self.assertEqual(result["errors"], [])
            self.assertEqual(result["rows"][0]["status"], "TWO_RU_2XX")
            p.write_text(json.dumps(records[0]) + "\n" + json.dumps(records[0]))
            result = collect(plan, shard.parent)
            self.assertEqual(result["complete"], 0)
            self.assertTrue(result["errors"])

    def test_bad_count_and_held(self):
        with self.assertRaises(ValueError):
            parse_delta("## RU — added effective rules (1)\n")
        self.assertEqual(held_roots('var reviewedWeeklyHeldRoots = map[string]bool{\n"example.com": true,\n}'), ["example.com"])
