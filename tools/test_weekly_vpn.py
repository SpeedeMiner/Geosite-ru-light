import json
import tempfile
import unittest
from pathlib import Path
import os
import subprocess
from locked_geosite_inputs import locked_cli
from weekly_vpn_collect import collect

class WeeklyVPNTest(unittest.TestCase):
    def test_delta_and_held(self):
        report = "# Report\n## RU — added effective rules (2)\n\n- `full:example.com`\n- `domain:ru`\n\n## RU — no longer covered (0)\n"
        with tempfile.TemporaryDirectory() as tmp:
            plan = Path(tmp) / "plan"
            delta = Path(tmp) / "delta.md"
            delta.write_text(report)
            held = Path(tmp) / "held.go"
            held.write_text('var reviewedWeeklyHeldRoots = map[string]bool{\n"held.example.net": true,\n}')
            output = Path(tmp) / "output"
            subprocess.run([locked_cli()[1], "vpn-plan", delta, held, plan],
                           env=dict(os.environ, GITHUB_OUTPUT=str(output)), check=True)
            self.assertEqual(output.read_text(), "batches=[0]\nhas_targets=true\n")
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
