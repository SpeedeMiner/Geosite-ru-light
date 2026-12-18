import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from copy import deepcopy
from unittest.mock import patch
import test_parking_retirement_plan as _plan_mod
from parking_transaction import materialize,validate_operation
from apply_auto_promotion import apply_files,mark_applied,mutation_paths
from retired_domains import read,PATH

class ParkingTransactionTest(unittest.TestCase):
    def fixture(self):
        f=_plan_mod.ParkingPlanTest()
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

    def test_single_current_receipt_parking_and_closure(self):
        from test_maintenance_closure import receipt as closure_receipt
        from test_parking_lifecycle import cycle as parking_receipt
        from parking_lifecycle import update_parking, validate_parking
        from domain_verification_state import verified_cycle
        for evidence,reason in ((parking_receipt,"confirmed_parked"),(closure_receipt,"confirmed_service_closed")):
            with self.subTest(reason=reason):
                f=_plan_mod.ParkingPlanTest();s,c,h=f.fixture()
                proof=evidence("2026-12-19",3);r=s["domains"][h]
                for key in ("parking_receipts","consecutive_parking_cycles","parking_first_seen_at","parking_last_seen_at"):
                    r.pop(key)
                r["last_status"]=proof["verdict"]
                update_parking(r,None,proof,eligible=True,continuous=False,verify=verified_cycle)
                validate_parking(r,verified_cycle)
                self.assertEqual(r["parking_receipts"],[proof])
                sources=["data/v11-approved-effective-ru.txt","local/ru.txt"]
                candidate=f.plan(s,c,sources=lambda _:sources)["proposals"][0]
                op=materialize(candidate)
                self.assertEqual(op["registry_entry"]["reason"],reason)
                p=dict(cycle_key="2026-12-19",base_main=proof["source_sha"],blocked_by_cap=False,promotions=[],exclusions=[op])
                with TemporaryDirectory() as d:
                    root=Path(d);self.files(root,h);apply_files(root,p)
                    self.assertEqual((root/"local/ru.txt").read_text(),"full:api."+h+"\n")
                    self.assertEqual(read(root/PATH)["domains"][h]["reason"],reason)
                applied=mark_applied(s,p,"b"*40)
                self.assertEqual(applied["domains"][h]["quarantine_status"],"excluded")
                validate_parking(applied["domains"][h],verified_cycle)
                # A missing second proof or wrong cycle cannot authorize the operation.
                invalid=deepcopy(r);invalid["parking_receipts"][0]["asns"].pop("456")
                with self.assertRaises(ValueError): validate_parking(invalid,verified_cycle)
                stale=deepcopy(r);stale["last_run_id"]="4"
                self.assertFalse(f.plan(dict(s,domains={h:stale}),c,sources=lambda _:sources)["proposals"])

    def test_native_mutation_preflights_all_paths_and_registry_before_writes(self):
        from apply_auto_promotion import UNREGISTERED, FULL_LOSSES
        _,h,receipt=self.fixture()
        receipt["exclusions"].append(dict(host="gone.example.net",rule="full:gone.example.net"))
        with TemporaryDirectory() as d:
            root=Path(d);self.files(root,h)
            for name,content in ((UNREGISTERED,'var domains = [...]string{\n}\n'),
                                 (FULL_LOSSES,'var autoVerifiedFullLosses = [...]string{\ninvalid\n}\n')):
                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text(content)
            before={name:(root/name).read_bytes() for name in mutation_paths(receipt)}
            with self.assertRaises(ValueError):
                apply_files(root,receipt)
            self.assertEqual(before,{name:(root/name).read_bytes() for name in before})
            for bad in ({"README.md":"unexpected"},dict.fromkeys(before,"invalid registry")):
                with patch("apply_auto_promotion.journal.journal_release",return_value=bad):
                    with self.assertRaises(ValueError):
                        apply_files(root,receipt)
                self.assertEqual(before,{name:(root/name).read_bytes() for name in before})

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
