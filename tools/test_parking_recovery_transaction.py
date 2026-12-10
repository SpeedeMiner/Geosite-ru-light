"""Local Git replay tests: no external network or production ref writes."""
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import json
import subprocess

from test_parking_recovery import RecoveryTest as RecoveryFixture
from test_parking_retirement_plan import ParkingPlanTest as PlanFixture
from test_parking_transaction import ParkingTransactionTest as TransactionFixture
from parking_transaction import materialize as retirement_materialize
from parking_recovery_transaction import materialize,validate_operation,applied_matches
from parking_recovery import shadow_plan,due_hosts
from apply_auto_promotion import apply_files,mark_applied,mutation_paths,state_commit,digest,reconcile_receipts
from retired_domains import read,PATH
from routing_assertions import CATEGORIES
import promotion_transaction_journal as journal

class RecoveryTransactionTest(unittest.TestCase):
    def ready(self,state,registry,h,base="c"*40):
        f=RecoveryFixture()
        f.observe(state,registry,h,"2027-01-02",10)
        f.observe(state,registry,h,"2027-01-03",11)
        state["recovery_observations"][h]["receipts"][-1]["source_sha"]=base
        cats={k:dict(domain=[],domain_suffix=[]) for k in CATEGORIES}
        p=shadow_plan(registry,state,cats,{},set(),"2027-01-03",seeds=set(),traffic={h:"current"})
        return materialize(p["proposals"][0],state,registry["domains"][h])

    def test_retire_restore_roundtrip_and_tamper(self):
        f=TransactionFixture(); state,h,retire=f.fixture()
        with TemporaryDirectory() as d:
            root=Path(d);f.files(root,h)
            apply_files(root,retire);state=mark_applied(state,retire,"b"*40)
            reg=read(root/PATH)
            op=self.ready(state,reg,h)
            p=dict(cycle_key="2027-01-03",base_main="c"*40,blocked_by_cap=False,promotions=[op],exclusions=[])
            self.assertEqual(mutation_paths(p),{"local/ru.txt","data/v11-approved-effective-ru.txt",str(PATH)})
            with self.assertRaises(ValueError):
                validate_operation(op,state,p["cycle_key"],base_main="d"*40)
            with self.assertRaises(ValueError):
                validate_operation(op,state,p["cycle_key"],seeds=set(),traffic={})
            corrupt=deepcopy(p);corrupt["promotions"][0]["recovery_event"]["evidence_sha256"]="f"*64
            with self.assertRaises(ValueError): apply_files(root,corrupt)
            self.assertEqual(read(root/PATH),reg)
            with self.assertRaises(ValueError): mark_applied(state,corrupt,"d"*40)
            original=deepcopy(state["domains"][h])
            apply_files(root,p);target=mark_applied(state,p,"d"*40)
            entry=read(root/PATH)["domains"][h]
            self.assertEqual(entry["status"],"restored")
            self.assertEqual(entry["history"],[op["recovery_event"]])
            self.assertEqual(entry["operation_id"],reg["domains"][h]["operation_id"])
            self.assertIn("full:"+h,(root/"local/ru.txt").read_text().splitlines())
            self.assertIn("full:api."+h,(root/"local/ru.txt").read_text().splitlines())
            self.assertEqual(target["domains"][h],original)
            self.assertTrue(applied_matches(target,op,"d"*40))
            self.assertFalse(applied_matches(target,op,"e"*40))
            self.assertEqual(due_hosts(read(root/PATH),target,"2027-02-01"),[])
            with self.assertRaises(ValueError): apply_files(root,p)
            with self.assertRaises(ValueError): mark_applied(target,p,"e"*40)

    def git(self,*args):
        return subprocess.check_output(["git",*args],text=True,stderr=subprocess.STDOUT).strip()

    def receipt(self,state,tip,base,cycle,promotions,exclusions):
        return dict(schema_version=1,cycle_key=cycle,base_main=base,state_tip=tip,state_sha256=digest(state),
                    dry_run=False,validation="full_build_and_semantic_gate_passed",validated_dat_sha256="a"*64,
                    blocked_by_cap=False,previous_cycle_usage={"promotions":0,"exclusions":0},
                    promotions=promotions,exclusions=exclusions)

    def main_commit(self,receipt):
        apply_files(Path.cwd(),receipt)
        path=Path(journal.RECEIPT_DIR)/(receipt["state_tip"]+".json")
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(journal.canonical(receipt))
        self.git("add",*sorted(mutation_paths(receipt)),str(path))
        self.git("commit","-m","fixture apply")
        return self.git("rev-parse","HEAD"),str(path)

    def test_two_historical_receipts_and_exact_git_replay(self):
        old=os.getcwd()
        with TemporaryDirectory() as d:
            os.chdir(d)
            try:
                self.git("init","-b","main");self.git("config","user.name","fixture");self.git("config","user.email","fixture@example.net")
                s,c,h=PlanFixture().fixture()
                TransactionFixture().files(Path.cwd(),h)
                Path("data/auto-direct-traffic-candidates.tsv").write_text(h+"\tdocumented current DIRECT traffic policy\n")
                self.git("add",".");self.git("commit","-m","base")
                base=self.git("rev-parse","HEAD")
                s["domains"][h]["parking_receipts"][-1]["source_sha"]=base
                tip=state_commit(base,s)
                candidate=PlanFixture().plan(s,c,sources=lambda _:["data/v11-approved-effective-ru.txt","local/ru.txt"])["proposals"][0]
                p=self.receipt(s,tip,base,"2026-12-19",[],[retirement_materialize(candidate)])
                main,path=self.main_commit(p)
                retired=mark_applied(s,p,main);retired_tip=state_commit(tip,retired)
                record=dict(base_main=base,target_main=main,base_state=tip,target_state=retired_tip,cycle=p["cycle_key"],event="schedule")
                journal.validate_exact_transition(record,p,path)
                self.assertEqual(reconcile_receipts(main,retired)[p["cycle_key"]]["exclusions"],1)
                observed=deepcopy(retired);op=self.ready(observed,read(PATH),h,main)
                observed_tip=state_commit(retired_tip,observed)
                recovery=self.receipt(observed,observed_tip,main,"2027-01-03",[op],[])
                recovered_main,recovered_path=self.main_commit(recovery)
                recovered=mark_applied(observed,recovery,recovered_main)
                recovered_tip=state_commit(observed_tip,recovered)
                record=dict(base_main=main,target_main=recovered_main,base_state=observed_tip,target_state=recovered_tip,cycle=recovery["cycle_key"],event="schedule")
                journal.validate_exact_transition(record,recovery,recovered_path)
                usage=reconcile_receipts(recovered_main,recovered)
                self.assertEqual(usage[p["cycle_key"]]["exclusions"],1)
                self.assertEqual(usage[recovery["cycle_key"]]["promotions"],1)
                bad=deepcopy(recovery);bad["promotions"][0]["registry_entry_sha256"]="f"*64
                with self.assertRaises(ValueError): journal.validate_exact_transition(record,bad,recovered_path)
                # Any additional tracked mutation, even with correct State,
                # is outside the allowed typed operation.
                Path("foreign.txt").write_text("unexpected")
                self.git("add","foreign.txt");self.git("commit","--amend","--no-edit")
                wrong=self.git("rev-parse","HEAD")
                bad_state=mark_applied(observed,recovery,wrong)
                wrong_tip=state_commit(observed_tip,bad_state)
                with self.assertRaises(ValueError): journal.validate_exact_transition(dict(record,target_main=wrong,target_state=wrong_tip),recovery,recovered_path)
                self.git("reset","--hard",recovered_main)
                reg=read(PATH);reg["domains"][h]["status"]="retired";reg["domains"][h]["history"]=[]
                PATH.write_text(json.dumps(reg))
                self.git("add",str(PATH));self.git("commit","-m","unreceipted registry rollback")
                with self.assertRaisesRegex(ValueError,"registry diverges"): reconcile_receipts(self.git("rev-parse","HEAD"),recovered)
                missing=deepcopy(recovered);del missing["recovery_applied"][op["operation_id"]]
                with self.assertRaises(ValueError): reconcile_receipts(recovered_main,missing)
                # Replay a complete new retirement generation using real Git
                # commits and a freshly observed State, not copied old proof.
                self.git("reset","--hard",recovered_main)
                from test_repeat_parking import RepeatParkingTest
                from parking_retirement_plan import shadow_plan as retirement_plan
                reg=read(PATH);second=deepcopy(recovered)
                for i,day in enumerate(("2027-01-04","2027-01-13","2027-01-22")):
                    second=RepeatParkingTest().observe(second,reg,h,day,100+i,source_sha=recovered_main)
                second_tip=state_commit(recovered_tip,second)
                self.assertEqual(reconcile_receipts(recovered_main,second),usage)
                cats={k:dict(domain=[],domain_suffix=[]) for k in CATEGORIES};cats["RU"]["domain"]=[h,"api."+h]
                candidate=retirement_plan(second,cats,{},set(),reg,day,root_for=lambda _:"example.net",
                    sources=lambda _:["data/v11-approved-effective-ru.txt","local/ru.txt"])["proposals"][0]
                again=self.receipt(second,second_tip,recovered_main,day,[],[retirement_materialize(candidate)])
                again_main,again_path=self.main_commit(again)
                again_state=mark_applied(second,again,again_main);again_tip=state_commit(second_tip,again_state)
                again_record=dict(base_main=recovered_main,target_main=again_main,base_state=second_tip,target_state=again_tip,cycle=day,event="schedule")
                journal.validate_exact_transition(again_record,again,again_path)
                counts=reconcile_receipts(again_main,again_state)
                self.assertEqual(counts[day]["exclusions"],1)
                self.assertEqual(len(read(PATH)["completed"][h]),1)
                self.assertEqual(again_state["retirement_archive"][op["operation_id"]],retired["domains"][h])
            finally:
                os.chdir(old)

if __name__=="__main__":
    unittest.main()
