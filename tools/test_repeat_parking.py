import unittest
from copy import deepcopy
from datetime import date,timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from test_parking_recovery import RecoveryTest as RecoveryFixture
from test_parking_recovery_transaction import RecoveryTransactionTest as TxFixture
from test_parking_transaction import ParkingTransactionTest as RetirementFixture
from test_parking_lifecycle import cycle
from parking_monitor import due_hosts,COHORT
from domain_verification_state import update,validate
from parking_retirement_plan import shadow_plan
from parking_transaction import materialize
from apply_auto_promotion import apply_files,mark_applied
from retired_domains import read,PATH
from routing_assertions import CATEGORIES

class RepeatParkingTest(unittest.TestCase):
    def observe(self,s,reg,h,day,run,*,source_sha="d"*40,make_cycle=cycle):
        c=make_cycle(day,run)
        c["source_sha"]=source_sha
        report=dict(schema_version=2,event="schedule",cycle_key=day,evidence_contract=2,
                    source_sha=source_sha,source_run=str(run),plan_sha256="a"*64,
                    targets=1,utls_complete=1,errors=[],skipped=[],rows=[dict(
                      host=h,cohort=COHORT,rule_type="full",published_rule=True,utls_complete=True,
                      last_checked_at=c["checked_at"],verdict=c["verdict"],asn_verdicts={a:c["verdict"] for a in c["asns"]},
                      cycle_evidence=c["asns"],direct_reasons=[])])
        registration=dict(registrable_domain="example.net",status="registered",
             dns=dict(status="delegated",answers=[dict(ns="ns.test.net",ip="1.1.1.1",rcode="NOERROR",ns_referral=True)]),
             rdap=dict(status="registered",http=200,url="https://rdap.example.net/domain/example.net"))
        return update(s,report,lambda _:{"status":"inconclusive"},retirement_registry=reg,
                      parking_scope_batch=lambda hosts,**kw:{host:registration for host in hosts})[0]

    def test_two_generations_and_fresh_receipts(self):
        f=RetirementFixture();s,h,first=f.fixture()
        with TemporaryDirectory() as d:
            root=Path(d);f.files(root,h)
            apply_files(root,first);s=mark_applied(s,first,"b"*40)
            reg=read(root/PATH)
            op=TxFixture().ready(s,reg,h)
            recovery=dict(cycle_key="2027-01-03",base_main="c"*40,blocked_by_cap=False,promotions=[op],exclusions=[])
            apply_files(root,recovery);s=mark_applied(s,recovery,"d"*40)
            reg=read(root/PATH);old=deepcopy(s["domains"][h]);oid=old["retirement_operation_id"]
            self.assertEqual(due_hosts(reg,s,[h],[],{h},"2027-01-03",allowed=lambda _:True),[])
            self.assertEqual(due_hosts(reg,s,[h],[],{h},"2027-01-04",allowed=lambda _:True),[h])
            day="2027-01-04"
            s=self.observe(s,reg,h,day,100)
            self.assertEqual(s["domains"][h]["consecutive_parking_cycles"],1)
            self.assertEqual(s["retirement_archive"][oid],old)
            cats={k:dict(domain=[],domain_suffix=[]) for k in CATEGORIES}
            cats["RU"]["domain"]=[h,"api."+h]
            p=shadow_plan(s,cats,{},set(),reg,day,root_for=lambda _:"example.net",
                          sources=lambda _:["local/ru.txt","data/v11-approved-effective-ru.txt"])
            op2=materialize(p["proposals"][0])
            receipt=dict(cycle_key=day,base_main="d"*40,blocked_by_cap=False,promotions=[],exclusions=[op2])
            apply_files(root,receipt);s=mark_applied(s,receipt,"e"*40);validate(s)
            reg2=read(root/PATH)
            self.assertEqual(reg2["completed"][h],[reg["domains"][h]])
            self.assertEqual(reg2["domains"][h]["status"],"retired")
            self.assertNotEqual(reg2["domains"][h]["operation_id"],oid)
            self.assertIn(oid,s["recovery_applied"])
            self.assertEqual(s["retirement_archive"][oid],old)

    def test_closure_current_state_and_weak_unknown(self):
        from test_maintenance_closure import receipt
        h="closed.example.net";reg=dict(schema_version=1,domains={})
        s=dict(schema_version=2,domains={})
        strong=self.observe(s,reg,h,"2027-01-04",100,make_cycle=receipt)
        r=strong["domains"][h]
        self.assertEqual(r["quarantine_status"],"ready_for_parked_exclusion")
        self.assertEqual(r["last_status"],"UNKNOWN")
        self.assertEqual(len(r["parking_receipts"]),1)
        self.assertIn("parking_scope",r)
        validate(strong)
        def weak(day,run):
            c=receipt(day,run)
            c["asns"]["456"].pop("service_closed")
            return c
        incomplete=self.observe(s,reg,h,"2027-01-04",100,make_cycle=weak)
        self.assertEqual(incomplete["domains"][h]["quarantine_status"],"quarantined")
        self.assertNotIn("parking_receipts",incomplete["domains"][h])

    def test_monitor_caps_and_coverage(self):
        s={"domains":{}}
        reg=dict(schema_version=1,domains={})
        names=[f"host{i:02}.example.net" for i in range(30)]
        self.assertEqual(len(due_hosts(reg,s,names,[],set(),"2027-01-01",allowed=lambda _:True)),10)
        self.assertEqual(due_hosts(reg,s,names,["example.net"],set(),"2027-01-01",allowed=lambda _:True),[])
        self.assertEqual(due_hosts(reg,s,names,[],set(names),"2027-01-01",allowed=lambda _:True),[])

    def test_ordinary_promoted_rule_preserves_original_receipt(self):
        h="old.example.net"
        original=dict(domain=h,rule_type="full:",source="external_candidate",quarantine_status="promoted",
                      last_status="ALIVE_RU",last_run_id="10",last_asns=["123","456"],
                      consecutive_success_cycles=2,consecutive_failure_cycles=0,cycle_key="2027-01-01",
                      last_checked_at="2027-01-01T01:00:00+00:00",applied_at="2027-01-01T02:00:00+00:00",
                      applied_commit="b"*40)
        state=dict(schema_version=2,domains={h:original})
        reg=dict(schema_version=1,domains={})
        self.assertEqual(due_hosts(reg,state,[h],[],set(),"2027-01-01",allowed=lambda _:True),[])
        self.assertEqual(due_hosts(reg,state,[h],[],set(),"2027-01-02",allowed=lambda _:True),[h])
        next_state=self.observe(state,reg,h,"2027-01-02",101)
        self.assertEqual(next_state["promotion_archive"][h],original)
        self.assertEqual(next_state["domains"][h]["consecutive_parking_cycles"],1)
        self.assertEqual(state["domains"][h],original)
