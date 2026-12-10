import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from copy import deepcopy
from test_parking_retirement_plan import ParkingPlanTest as PlanFixture
from parking_transaction import materialize,validate_operation
from apply_auto_promotion import apply_files,mark_applied,mutation_paths
from retired_domains import read,PATH

class ParkingTransactionTest(unittest.TestCase):
    def fixture(self):
        f=PlanFixture()
        s,c,h=f.fixture()
        sources=["data/v11-approved-effective-ru.txt","local/ru.txt"]
        candidate=f.plan(s,c,sources=lambda _:sources)["proposals"][0]
        op=materialize(candidate)
        receipt=dict(cycle_key="2026-12-19",base_main="a"*40,blocked_by_cap=False,promotions=[],exclusions=[op])
        return s,h,receipt

    def files(self,root,h):
        for p in (root/"local",root/"data"): p.mkdir()
        (root/"local/ru.txt").write_text("full:"+h+"\nfull:api."+h+"\n")
        (root/"data/v11-approved-effective-ru.txt").write_text("full:"+h+"\nfull:api."+h+"\n")
        (root/PATH).write_text('{"schema_version":1,"domains":{}}\n')

    def test_typed_apply_and_state(self):
        s,h,p=self.fixture()
        with TemporaryDirectory() as d:
            root=Path(d); self.files(root,h)
            self.assertEqual(mutation_paths(p),{"local/ru.txt","data/v11-approved-effective-ru.txt",str(PATH)})
            apply_files(root,p)
            self.assertEqual((root/"local/ru.txt").read_text(),"full:api."+h+"\n")
            self.assertEqual(read(root/PATH)["domains"][h],p["exclusions"][0]["registry_entry"])
            with self.assertRaises(ValueError): apply_files(root,p)
        target=mark_applied(s,p,"b"*40)
        r=target["domains"][h]
        self.assertEqual(r["quarantine_status"],"excluded")
        self.assertFalse(r["parking_shadow_only"])
        self.assertEqual(r["retirement_operation_id"],p["exclusions"][0]["registry_entry"]["operation_id"])
        self.assertEqual(s["domains"][h]["quarantine_status"],"ready_for_parked_exclusion")

    def test_tampering_and_source_scope(self):
        s,h,p=self.fixture()
        op=p["exclusions"][0]
        with self.assertRaises(ValueError): validate_operation(op,s["domains"][h],p["cycle_key"],base_main="c"*40)
        corrupt=deepcopy(p); corrupt["exclusions"][0]["registry_entry"]["evidence_sha256"]="f"*64
        with self.assertRaises(ValueError): mark_applied(s,corrupt,"b"*40)
        with TemporaryDirectory() as d:
            root=Path(d);self.files(root,h)
            (root/"local/ru.txt").write_text("domain:"+h+"\n")
            with self.assertRaises(ValueError): apply_files(root,p)
            self.assertEqual(read(root/PATH)["domains"],{})
            self.assertEqual((root/"local/ru.txt").read_text(),"domain:"+h+"\n")

if __name__=="__main__":
    unittest.main()
