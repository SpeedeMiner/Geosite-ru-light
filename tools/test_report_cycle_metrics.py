import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from report_cycle_metrics import checked_inputs, jobs_export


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
                (root/key/name).write_text(json.dumps(dict(base_main=identity["source_sha"]) if key=="promotion" else identity))
            inputs, hashes=checked_inputs(root,identity)
            self.assertEqual(set(inputs),set(paths))
            self.assertEqual(set(hashes),set(paths))
            (root/"vpn/weekly-vpn-report.json").write_text(json.dumps(dict(identity,source_attempt="1")))
            with self.assertRaises(ValueError):
                checked_inputs(root,identity)


if __name__=="__main__":
    unittest.main()
