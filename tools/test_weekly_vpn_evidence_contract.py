"""Offline regression tests for the current VPN evidence contract."""
import copy
import csv
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from weekly_vpn_canary import CONTROLS, evaluate
from weekly_vpn_classify import classify
from weekly_vpn_collect import collect
from weekly_vpn_evidence_contract import FIELDS, VERSION, binding, producer_binding


class CurrentEvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.plan = root / "plan"
        self.plan.mkdir()
        self.results = root / "results"
        shard = self.results / "weekly-vpn-shard-0"
        shard.mkdir(parents=True)
        self.output = shard / "vpnobratno-observations.jsonl"
        self.env = {"GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
                    "GITHUB_SHA": "a"*40, "GITHUB_EVENT_NAME": "schedule"}
        self.targets = [dict(host=h, rule=h, type="full", cohort="weekly_hold",
                             url="https://"+h+"/", markers="", source="fixture")
                        for h in ("one.example.com", "two.example.com")]
        self.manifest = dict(evidence_contract=VERSION, targets=self.targets,
                             batch_count=1, source_run="123", source_attempt="1",
                             source_sha="a"*40, event="schedule", skipped=[],
                             canary_required=True, tls_trust_store_required=True)
        (self.plan / "manifest.json").write_text(json.dumps(self.manifest))
        self.batch = self.plan / "batch-000.tsv"
        with self.batch.open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=FIELDS, delimiter="\t")
            writer.writeheader()
            writer.writerows(self.targets)
        control = dict(hops=[dict(tcp=True, tls=True, tls_verified=True,
                                 tls_trust_store="system", http=200, body_sample="content")])
        healthy = evaluate({host: control for host in CONTROLS})
        self.records = []
        for target in self.targets:
            for asn, ip in ((12389, "8.8.8.8"), (12714, "1.1.1.1")):
                obs = dict(host=target["host"], observed_at="2026-12-08T09:35:00Z",
                           hops=[dict(control["hops"][0], ip="9.9.9.9",
                                      ipv4=["9.9.9.9"], ipv6=[])])
                verdict, reason = classify(obs)
                self.records.append(dict(host=target["host"], rule=target["rule"],
                    type=target["type"], url=target["url"], vpn_country="RU",
                    vpn_asn=asn, vpn_exit_ip=ip, verified_by_sources=2, asn_conflict=False,
                    engine="utls-chrome", observed_at=obs["observed_at"],
                    evidence=obs, verdict=verdict, reason=reason, state="available",
                    http=200, tls_verify_result=0, tls_trust_store="system",
                    canary=dict(pre=copy.deepcopy(healthy), post=copy.deepcopy(healthy)), source_run="123",
                    source_attempt="1", source_sha="a"*40", **binding(self.plan, 0)))

    def run_collect(self, records=None):
        self.output.write_text("\n".join(json.dumps(r) for r in
                              (self.records if records is None else records))+"\n")
        with patch.dict("os.environ", self.env):
            return collect(self.plan, self.results, require_current=True)

    def test_complete_pair_and_current_provenance(self):
        self.assertEqual(producer_binding(self.batch, self.env), binding(self.plan, 0))
        report = self.run_collect()
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["utls_complete"], 2)
        self.assertTrue(all(row["verdict"] == "ALIVE_RU" for row in report["rows"]))

    def test_wrong_engine_rule_binding_and_exit_metadata(self):
        for change in (dict(engine="legacy"), dict(rule="other.example.com"),
                       dict(plan_sha256="b"*64), dict(batch_sha256="b"*64),
                       dict(batch_index=1), dict(evidence_contract=True),
                       dict(vpn_asn="012389"), dict(vpn_asn=True),
                       dict(vpn_exit_ip="2001:4860:4860::8888"),
                       dict(vpn_exit_ip="127.0.0.1"), dict(verified_by_sources=True),
                       dict(source_attempt="2"), dict(reason="wrong"),
                       dict(http=404), dict(observed_at="not-a-date")):
            with self.subTest(change=change):
                records = copy.deepcopy(self.records)
                records[0].update(change)
                result = self.run_collect(records)
                self.assertTrue(result["errors"])
                self.assertEqual(result["utls_complete"], 0)

    def test_mixed_exit_pair_and_duplicate_ip_rejected(self):
        for change in (dict(vpn_asn=8359, vpn_exit_ip="9.9.9.9"),
                       dict(vpn_exit_ip="9.9.9.9"), dict(vpn_exit_ip="1.1.1.1")):
            records = copy.deepcopy(self.records)
            records[2].update(change)
            report = self.run_collect(records)
            self.assertTrue(report["errors"])
            self.assertEqual(report["utls_complete"], 0)

    def test_missing_and_extra_observations(self):
        self.assertEqual(self.run_collect(self.records[:-1])["utls_complete"], 0)
        third = dict(self.records[0], vpn_asn=8359, vpn_exit_ip="9.9.9.9")
        for extra in (third, self.records[0]):
            result = self.run_collect(self.records+[extra])
            self.assertTrue(result["errors"])
            self.assertEqual(result["utls_complete"], 0)

    def test_canary_must_be_consistent_per_exit(self):
        records = copy.deepcopy(self.records)
        controls = records[2]["canary"]["post"]["controls"]
        row = controls[next(iter(controls))]
        row.update(ok=False, error="timeout")
        records[2]["canary"]["post"]["passed"] = 4
        report = self.run_collect(records)
        self.assertTrue(report["errors"])
        self.assertEqual(report["utls_complete"], 0)

    def test_current_ci_rejects_legacy_or_stale_plan(self):
        self.env["GITHUB_RUN_ATTEMPT"] = "2"
        with self.assertRaisesRegex(ValueError, "current CI"):
            self.run_collect()
        self.env["GITHUB_RUN_ATTEMPT"] = "1"
        del self.manifest["evidence_contract"]
        (self.plan / "manifest.json").write_text(json.dumps(self.manifest))
        with self.assertRaisesRegex(ValueError, "current VPN evidence"):
            self.run_collect()

    def test_tsv_must_match_manifest(self):
        self.batch.write_text(self.batch.read_text().replace("weekly_hold", "weekly_delta", 1))
        with self.assertRaisesRegex(ValueError, "batch TSV differs"):
            self.run_collect()

    def test_complete_negative_evidence_still_counts(self):
        records = copy.deepcopy(self.records)
        for r in records:
            r["evidence"].update(error="tcp_refused", hops=[dict(error="tcp_refused")])
            r.update(verdict="DEAD", reason="tcp_refused", state="DEAD",
                     http=None, tls_verify_result=None, tls_trust_store=None)
        report = self.run_collect(records)
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["utls_complete"], 2)
        self.assertTrue(all(row["verdict"] == "DEAD" for row in report["rows"]))
