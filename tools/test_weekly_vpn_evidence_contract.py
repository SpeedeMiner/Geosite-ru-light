"""Offline regression tests for the current VPN evidence contract."""
import copy
import csv
import hashlib
import json
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from weekly_vpn_canary import CONTROLS, evaluate
from weekly_vpn_classify import classify
from weekly_vpn_collect import collect
from weekly_vpn_evidence_contract import FIELDS, VERSION, binding, producer_binding
from weekly_vpn_exit_receipt import make_receipt, write_receipt, read_receipt


def stamp(value):
    return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())


class ReceiptSerializationTests(unittest.TestCase):
    def test_native_writer_preserves_utf8_receipt_bytes_and_never_overwrites(self):
        receipt = {"z": "<>& / \\u2028", "a": "\u044f\u2028\u2029\n\"\\"}
        raw = json.dumps(receipt, sort_keys=True, ensure_ascii=False,
                         separators=(",", ":"), allow_nan=False).encode("utf-8")
        digest = hashlib.sha256(raw).hexdigest()
        with TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(write_receipt(root, receipt), digest)
            self.assertEqual((root / f"vpn-exit-{digest}.json").read_bytes(), raw)
            with self.assertRaises(ValueError):
                write_receipt(root, receipt)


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
        self.shard = shard
        self.receipts = {}
        self.digests = {}
        for asn, ip in ((12389, "8.8.8.8"), (12714, "1.1.1.1")):
            phases = []
            for when in ("2026-12-08T09:34:59Z", "2026-12-08T09:35:01Z"):
                raw = {h: dict(copy.deepcopy(control), host=h, observed_at=when) for h in CONTROLS}
                phases.append(dict(evaluate(raw), raw=raw, started=stamp(when), finished=stamp(when)))
            receipt = make_receipt(binding(self.plan, 0),
                {k: self.manifest[k] for k in ("source_run", "source_sha", "source_attempt", "event")},
                asn, ip, 2, *phases)
            self.receipts[asn] = receipt
            self.digests[asn] = write_receipt(shard, receipt)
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
                    exit_receipt_sha256=self.digests[asn], source_run="123",
                    source_attempt="1", source_sha="a"*40, **binding(self.plan, 0)))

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

    def test_single_download_flattening_and_tampering(self):
        import shutil
        self.output.write_text("\n".join(json.dumps(r) for r in self.records) + "\n")
        flat = self.results / "reports" / "main"
        flat.mkdir(parents=True)
        for path in self.shard.iterdir():
            shutil.move(str(path), str(flat / path.name))
        self.shard.rmdir()
        (self.results / "metrics").mkdir()
        with patch.dict("os.environ", self.env):
            report = collect(self.plan, self.results, require_current=True, strict_all_shards=True)
            self.assertEqual(report["errors"], [])
            self.assertEqual(report["utls_complete"], 2)
            records = [json.loads(line) for line in (flat / self.output.name).read_text().splitlines()]
            records[0]["source_sha"] = "b" * 40
            (flat / self.output.name).write_text("\n".join(json.dumps(r) for r in records) + "\n")
            self.assertTrue(collect(self.plan, self.results, require_current=True)["errors"])

    def test_flattened_surviving_nonzero_shard(self):
        import shutil
        self.make_shards(21)
        shutil.rmtree(self.results / "weekly-vpn-shard-0")
        shard = self.results / "weekly-vpn-shard-1"
        flat = self.results / "reports" / "main"
        flat.mkdir(parents=True)
        for path in shard.iterdir():
            shutil.move(str(path), str(flat / path.name))
        shard.rmdir()
        with patch.dict("os.environ", self.env):
            report = collect(self.plan, self.results, require_current=True)
            self.assertEqual(report["errors"], [])
            self.assertEqual(report["status"], "warning")
            self.assertEqual(report["incomplete_shards"][0]["batch_index"], 0)
            self.assertTrue(collect(self.plan, self.results, require_current=True, strict_all_shards=True)["errors"])

    def test_unknown_diagnostics_survive_actual_collector(self):
        records=copy.deepcopy(self.records)
        for rec in records:
            obs=rec["evidence"]
            obs["hops"][-1].update(http=403,body_sample="private content",headers={})
            obs["final_url"]=rec["url"]+"?token=fixture-secret"
            rec.update(verdict="UNKNOWN",reason="ambiguous_http",http=403,state="UNKNOWN")
        result=self.run_collect(records)
        self.assertEqual(result["errors"],[])
        self.assertEqual(result["utls_complete"],2)
        for row in result["rows"]:
            self.assertEqual(row["verdict"],"UNKNOWN")
            for proof in row["cycle_evidence"].values():
                self.assertEqual(proof["reason"],"ambiguous_http")
                self.assertEqual(proof["http"],403)
                self.assertEqual(proof["tls_trust_store"],"system")
                self.assertEqual(proof["final_host"],row["host"])
                self.assertNotIn("fixture-secret",str(proof))
                self.assertNotIn("private content",str(proof))

    def make_shards(self,count):
        from weekly_vpn_partition import POLICY, balanced_batches
        self.targets=[dict(self.targets[0],host=f"h{i}.example.com",rule=f"h{i}.example.com",
                           url=f"https://h{i}.example.com/") for i in range(count)]
        self.manifest.update(targets=self.targets,batch_count=(count+19)//20,batch_policy=POLICY)
        (self.plan/"manifest.json").write_text(json.dumps(self.manifest))
        templates={r["vpn_asn"]:r for r in self.records}
        for path in self.shard.glob("vpn-exit-*.json"):
            path.unlink()
        for i,targets in enumerate(balanced_batches(self.targets)):
            batch=self.plan/f"batch-{i:03d}.tsv"
            shard=self.results/f"weekly-vpn-shard-{i}"
            shard.mkdir(exist_ok=True)
            with batch.open("w",newline="") as stream:
                writer=csv.DictWriter(stream,fieldnames=FIELDS,delimiter="\t")
                writer.writeheader()
                writer.writerows(targets)
            identity={k:self.manifest[k] for k in ("source_run","source_sha","source_attempt","event")}
            records=[]
            for asn,ip in ((12389,"8.8.8.8"),(12714,"1.1.1.1")):
                # Reuse actual raw pre/post controls, recompute receipt for this shard.
                phases=[]
                control=dict(hops=[dict(tcp=True,tls=True,tls_verified=True,
                    tls_trust_store="system",http=200,body_sample="content")])
                for when in ("2026-12-08T09:34:59Z","2026-12-08T09:35:01Z"):
                    raw={h:dict(copy.deepcopy(control),host=h,observed_at=when) for h in CONTROLS}
                    phases.append(dict(evaluate(raw),raw=raw,started=stamp(when),finished=stamp(when)))
                receipt=make_receipt(binding(self.plan,i),identity,asn,ip,2,*phases)
                digest=write_receipt(shard,receipt)
                for target in targets:
                    record=copy.deepcopy(templates[asn])
                    record.update(host=target["host"],rule=target["rule"],url=target["url"],
                                  exit_receipt_sha256=digest,**binding(self.plan,i))
                    record["evidence"]["host"]=target["host"]
                    records.append(record)
            (shard/"vpnobratno-observations.jsonl").write_text(
                "\n".join(json.dumps(r) for r in records)+"\n")
    def test_bound_core_receipt_in_actual_collector(self):
        import hashlib
        policy=("ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\n"+
                "".join(f"AS{i}\tCORE_CORPORATE\tGroup\tNote\n" for i in range(100,110))+
                "AS201\tSHARED_INFRA\tShared\tNote\n").encode()
        core=b"9.9.9.0/24 # AS100,AS201\n"
        assets={}
        for name,file,raw in (("geoip_RU_company_asn_core_bgp_prefixes.txt","core.txt",core),
                              ("geoip_RU_company_asn_policy.tsv","policy.tsv",policy)):
            (self.plan/file).write_bytes(raw)
            assets[name]={"size":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
        receipt=dict(repository="SpeedeMiner/Geoip-ru-server",tag="latest-geoip-client-v41",
                     assets=assets,validated_core_prefixes=1,release_id=123)
        (self.plan/"geosite_RU_geoip_upstream.json").write_text(json.dumps(receipt))
        self.manifest["core_snapshot"]=receipt
        self.make_shards(2)  # rebind real evidence and both canary receipts to the plan
        with patch.dict("os.environ",self.env):
            report=collect(self.plan,self.results,require_current=True)
            self.assertEqual(report["errors"],[])
            self.assertEqual(report["utls_complete"],2)
            for row in report["rows"]:
                self.assertEqual(row["core_snapshot"],receipt)
                self.assertIn("ru_asn_ip",row["direct_reasons"])
                self.assertTrue(all(p["ru_core"] for p in row["cycle_evidence"].values()))
            (self.plan/"core.txt").write_bytes(core+b"# tamper\n")
            with self.assertRaisesRegex(ValueError,"digest mismatch"):
                collect(self.plan,self.results,require_current=True)

    def test_balanced_multi_shard_receipts_and_exact_partition(self):
        self.make_shards(21)
        with patch.dict("os.environ",self.env):
            result=collect(self.plan,self.results,require_current=True)
            self.assertEqual(result["errors"],[])
            self.assertEqual(result["utls_complete"],21)
            # Moving a row across shards is forbidden even before receipt validation.
            batch=self.plan/"batch-001.tsv"
            raw=batch.read_text()
            batch.write_text(raw.replace("h11.example.com","h0.example.com"))
            with self.assertRaisesRegex(ValueError,"batch TSV differs"):
                collect(self.plan,self.results,require_current=True)

    def test_three_valid_one_missing_and_integrity(self):
        import shutil
        from weekly_vpn_evidence_contract import omitted_targets, collector_omitted_targets
        self.make_shards(61)
        shutil.rmtree(self.results/"weekly-vpn-shard-3")
        with patch.dict("os.environ",self.env):
            result=collect(self.plan,self.results,require_current=True)
            self.assertEqual(result["errors"],[])
            self.assertEqual(result["status"],"warning")
            self.assertEqual(result["utls_complete"],46)
            self.assertEqual(len(omitted_targets(result)),15)
            self.assertEqual(collector_omitted_targets(result), omitted_targets(result))
            self.assertEqual(result["incomplete_shards"][0]["batch_index"],3)
            self.assertTrue(collect(self.plan,self.results,require_current=True,strict_all_shards=True)["errors"])
            path=self.results/"weekly-vpn-shard-0"/"vpnobratno-observations.jsonl"
            records=[json.loads(x) for x in path.read_text().splitlines()]
            records[0]["source_sha"]="b"*40
            path.write_text("\n".join(json.dumps(x) for x in records)+"\n")
            self.assertTrue(collect(self.plan,self.results,require_current=True)["errors"])
            shutil.rmtree(self.results)
            self.assertTrue(collect(self.plan,self.results,require_current=True)["errors"])

    def test_native_plan_binds_redirect_snapshot(self):
        import hashlib
        from weekly_vpn_evidence_contract import read_collector_plan
        path = self.plan / "redirect-rules.txt"
        raw = b"full:one.example.com\ndomain:example.net\n"
        path.write_bytes(raw)
        self.manifest["redirect_rules_sha256"] = hashlib.sha256(raw).hexdigest()
        (self.plan / "manifest.json").write_text(json.dumps(self.manifest))
        verified = read_collector_plan(self.plan)
        self.assertEqual(verified["redirect_rules"], {"domain": ["one.example.com"],
                                                     "domain_suffix": ["example.net"]})
        self.assertEqual(verified["batches"][0]["binding"], binding(self.plan, 0))
        path.write_bytes(raw + b"domain:com\n")
        with self.assertRaisesRegex(ValueError, "redirect rule snapshot digest mismatch"):
            read_collector_plan(self.plan)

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
        records[2]["exit_receipt_sha256"] = self.digests[12714]
        report = self.run_collect(records)
        self.assertTrue(report["errors"])
        self.assertEqual(report["utls_complete"], 0)

    def replace_receipt(self, asn, change):
        old = self.digests[asn]
        (self.shard / f"vpn-exit-{old}.json").unlink()
        receipt = copy.deepcopy(self.receipts[asn])
        change(receipt)
        new = write_receipt(self.shard, receipt)
        records = copy.deepcopy(self.records)
        for record in records:
            if record["vpn_asn"] == asn:
                record["exit_receipt_sha256"] = new
        return records

    def test_recomputed_canary_rejects_forged_summary(self):
        def change(receipt):
            for raw in receipt["pre"]["raw"].values():
                raw["error"] = "http_timeout"
        result = self.run_collect(self.replace_receipt(12389, change))
        self.assertTrue(any("summary differs" in e for e in result["errors"]))
        self.assertEqual(result["utls_complete"], 0)

    def test_target_outside_pre_post_window(self):
        records = copy.deepcopy(self.records)
        records[0]["observed_at"] = records[0]["evidence"]["observed_at"] = "2026-12-08T09:35:02Z"
        result = self.run_collect(records)
        self.assertTrue(any("outside canary window" in e for e in result["errors"]))
        self.assertEqual(result["utls_complete"], 0)

    def test_independent_threshold_is_preserved(self):
        def reduce(receipt, passing):
            for phase in ("pre", "post"):
                row = receipt[phase]
                for host in list(CONTROLS)[passing:]:
                    row["raw"][host]["error"] = "http_timeout"
                row.update(evaluate(row["raw"]))
        # Use distinct fixture resets for each scenario; restore original file.
        records = self.replace_receipt(12389, lambda r: reduce(r, 3))
        result = self.run_collect(records)
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["utls_complete"], 2)
        (self.shard / f"vpn-exit-{records[0]['exit_receipt_sha256']}.json").unlink()
        write_receipt(self.shard, self.receipts[12389])
        result = self.run_collect(self.replace_receipt(12389, lambda r: reduce(r, 2)))
        self.assertTrue(any("VPN_EXIT_DEGRADED" in e for e in result["errors"]))
        self.assertEqual(result["utls_complete"], 0)

    def test_exit_window_has_bounded_duration(self):
        def change(receipt):
            receipt["pre"]["started"] -= 121
        result = self.run_collect(self.replace_receipt(12389, change))
        self.assertTrue(any("invalid exit observation window" in e for e in result["errors"]))
        self.assertEqual(result["utls_complete"], 0)

    def test_receipt_byte_tamper_and_missing_receipt(self):
        path = self.shard / f"vpn-exit-{self.digests[12389]}.json"
        self.assertEqual(read_receipt(path)[0], self.digests[12389])
        path.write_bytes(path.read_bytes()+b" ")
        result = self.run_collect()
        self.assertTrue(any("digest mismatch" in e for e in result["errors"]))
        self.assertEqual(result["utls_complete"], 0)
        path.unlink()
        self.assertEqual(self.run_collect()["utls_complete"], 0)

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
