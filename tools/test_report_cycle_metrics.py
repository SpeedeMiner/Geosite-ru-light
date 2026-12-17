import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from report_cycle_metrics import checked_inputs, jobs_export, report
from datetime import datetime, timezone
from domain_verification_codec import serialize
from pipeline_telemetry import Counters


class CycleMetricsTest(unittest.TestCase):
    def test_jobs_pagination(self):
        self.assertEqual(jobs_export([dict(total_count=2,jobs=[dict(id=1)]),dict(total_count=2,jobs=[dict(id=2)])])["total_count"],2)
        with self.assertRaises(ValueError):
            jobs_export([dict(total_count=2,jobs=[dict(id=1)])])
        with self.assertRaises(ValueError):
            jobs_export([dict(total_count=2,jobs=[dict(id=1),dict(id=1)])])

    def test_same_attempt_only(self):
        identity=dict(source_run="1",source_sha="a"*40,source_attempt="2")
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            paths={"discovery":"geosite_RU_discovery_status.json","plan":"manifest.json","vpn":"weekly-vpn-report.json","quarantine":"weekly-quarantine-report.json","promotion":"auto-promotion.json"}
            for key,name in paths.items():
                (root/key).mkdir()
                (root/key/name).write_text(json.dumps(dict(identity,base_main=identity["source_sha"]) if key=="promotion" else identity))
            inputs, hashes=checked_inputs(root,identity)
            self.assertEqual(set(inputs),set(paths))
            self.assertEqual(set(hashes),set(paths))
            (root/"vpn/weekly-vpn-report.json").write_text(json.dumps(dict(identity,source_attempt="1")))
            with self.assertRaises(ValueError):
                checked_inputs(root,identity)
            (root/"vpn/weekly-vpn-report.json").write_text(json.dumps(identity))
            (root/"promotion/auto-promotion.json").write_text(json.dumps(dict(identity,base_main=identity["source_sha"],source_attempt="1")))
            with self.assertRaises(ValueError):
                checked_inputs(root,identity)

    def test_complete_cycle_output_and_state_guard(self):
        identity=dict(source_run="1",source_sha="a"*40,source_attempt="2")
        counts=Counters().snapshot()
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            output=root/"output"
            output.mkdir()
            rows=[dict(host="a.example",utls_complete=True,contradictory=False,published_rule=False,direct_reasons=["ru_asn_ip"])]
            data={
                "discovery/geosite_RU_discovery_status.json":dict(collection_state="complete",unique_eligible_candidates=1,candidate_observations=2),
                "plan/manifest.json":dict(deferred_queue_age_days=[1,2],deferred_queue_age_missing=0),
                "vpn/weekly-vpn-report.json":dict(rows=rows,status="complete",errors=[],incomplete_shards=[],targets=1,repeated_work=0,work_items=1),
                "quarantine/weekly-quarantine-report.json":{},
                "promotion/auto-promotion.json":dict(base_main=identity["source_sha"],dry_run=True),
            }
            for path,values in data.items():
                p=root/path
                p.parent.mkdir(exist_ok=True)
                p.write_text(json.dumps(dict(identity,operation_counts=counts,**values)))
            raw=serialize({"schema_version":2,"domains":{}})
            (root/"state.json").write_bytes(serialize({"schema_version":2,"domains":{}},version=3))
            (root/"quarantine/state.json").write_bytes(raw)
            (root/"state-tip.txt").write_text("b"*40)
            job=dict(id=1,name="weekly-vpn-measure (0)",started_at="2026-12-10T00:00:00Z",completed_at="2026-12-10T00:02:00Z",conclusion="success")
            (root/"jobs-pages.json").write_text(json.dumps([dict(total_count=1,jobs=[job])]))
            result=report(root,output,identity,datetime(2026,12,10,tzinfo=timezone.utc))
            self.assertEqual(result["metrics"]["Unique discovery yield"]["value"],0.5)
            self.assertEqual(result["metrics"]["VPN verification yield"]["value"],1)
            self.assertEqual(result["metrics"]["Verification cost"]["value"],2)
            self.assertFalse(result["authorization"])
            self.assertTrue((output/"metrics.md").is_file())
            (root/"quarantine/state.json").write_bytes(serialize({"schema_version":1,"domains":{}}))
            with self.assertRaisesRegex(ValueError,"committed State differs"):
                report(root,output,identity,datetime(2026,12,10,tzinfo=timezone.utc))


if __name__=="__main__":
    unittest.main()
