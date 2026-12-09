import json
import tempfile
import unittest
from pathlib import Path
from weekly_vpn_plan import make_plan, parse_delta, held_roots, rotation, ROTATION_ANCHOR, BATCH_SIZE
from datetime import timedelta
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

    def test_unknown_rotation(self):
        hosts = [f"host{i}.example.com" for i in range(327)]
        snapshot = "\n".join(hosts)
        rules = {"domain": hosts[:100], "domain_suffix": hosts[100:]}
        seen = set()
        for week in range(9):
            targets, info = rotation(snapshot, rules, ROTATION_ANCHOR + timedelta(days=week))
            self.assertTrue(20 <= len(targets) <= 40)
            self.assertFalse(seen & set(h for h, _ in targets))
            seen.update(h for h, _ in targets)
            self.assertEqual(info["partitions"], 9)
            self.assertTrue(all(kind == ("full" if host in rules["domain"] else "domain")
                                for host, kind in targets))
        self.assertEqual(seen, set(hosts))
        a, _ = rotation(snapshot, rules, ROTATION_ANCHOR)
        b, _ = rotation(snapshot, rules, ROTATION_ANCHOR + timedelta(days=9))
        self.assertEqual(a, b)
        with self.assertRaises(ValueError):
            rotation("example.ru", rules, ROTATION_ANCHOR)

    def test_unknown_plan_uses_distinct_cohort(self):
        with tempfile.TemporaryDirectory() as tmp:
            plan = Path(tmp) / "plan"
            make_plan("## RU — added effective rules (0)\n", [], plan,
                      [("api.example.net", "full")], {"partition": 0})
            data = json.loads((plan / "manifest.json").read_text())
            self.assertEqual(data["targets"][0]["cohort"], "weekly_unknown")
            self.assertEqual(data["targets"][0]["type"], "full")
            self.assertEqual(data["rotation"]["partition"], 0)

    def test_mixed_weekly_plan_respects_shard_budget(self):
        import csv
        delta = [f"delta{i}.example.net" for i in range(85)]
        held = [f"held{i}.example.org" for i in range(71)]
        unknown = [(f"unknown{i}.example.com", "full") for i in range(37)]
        report = "## RU — added effective rules (85)\n" + "\n".join(
            f"- `full:{host}`" for host in delta)
        with tempfile.TemporaryDirectory() as tmp:
            plan = Path(tmp) / "plan"
            batches = make_plan(report, held, plan, unknown)
            self.assertEqual(len(batches), 10)
            sizes = []
            for batch in batches:
                with (plan / f"batch-{batch:03d}.tsv").open(newline="") as stream:
                    sizes.append(len(list(csv.DictReader(stream, delimiter="\t"))))
            self.assertEqual(sum(sizes), 193)
            self.assertEqual(max(sizes), BATCH_SIZE)
            self.assertEqual(min(sizes), 13)
            self.assertLessEqual(BATCH_SIZE, 24)

    def test_infra_signature_conflict(self):
        from weekly_vpn_collect import inconsistent_infra
        from test_weekly_vpn_classify import evidence
        a=evidence(404,'{"error":"missing"}',ru=True)
        b=evidence(405,'{"error":"method"}',ru=True)
        self.assertTrue(inconsistent_infra([{"evidence":a},{"evidence":b}]))
        self.assertFalse(inconsistent_infra([{"evidence":a},{"evidence":a}]))

class CycleDiagnosticTest(unittest.TestCase):
    def test_bounded_diagnostics_without_urls_bodies_or_tokens(self):
        from weekly_vpn_collect import diagnostic
        obs={"host":"example.com","final_url":"https://example.com/private?token=secret",
             "hops":[{"http":403,"tls_verified":True,"tcp":True,"tls":True,
                      "tls_trust_store":"system","headers":{},"body_sample":"private body"}]}
        d=diagnostic(obs)
        self.assertEqual(d,{"reason":"ambiguous_http","http":403,"error":None,
                            "tls_trust_store":"system","final_host":"example.com"})
        obs["error"]="token=secret"
        d=diagnostic(obs)
        self.assertEqual(d["reason"],"other")
        self.assertEqual(d["error"],"other")
        self.assertNotIn("secret",str(d))
