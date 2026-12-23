import unittest
from copy import deepcopy
import test_parking_transaction as _tx_mod
from apply_auto_promotion import mark_applied
from parking_recovery import due_hosts,record,validate_state,shadow_plan
from locked_geosite_inputs import CATEGORIES

class RecoveryTest(unittest.TestCase):
    def fixture(self):
        s,h,p=_tx_mod.ParkingTransactionTest().fixture()
        s=mark_applied(s,p,"b"*40)
        entry=p["exclusions"][0]["registry_entry"]
        reg=dict(schema_version=1,domains={h:entry})
        return s,reg,h

    def observe(self,s,reg,h,day,run,positive=True,reason=True,override=None):
        verdict=override or ("ALIVE_RU" if positive else "PARKED")
        asns={str(n):dict(verdict=verdict,dns=True,tls=True,ip="1.1.1.1",exit_ip=ip,sha256="b"*64,final_host=h,http=200,error=None,tls_trust_store="system")
              for n,ip in [(123,"8.8.8.8"),(456,"9.9.9.9")]}
        report=dict(event="schedule",cycle_key=day,evidence_contract=2,source_sha="c"*40,
                    plan_sha256="d"*64,source_run=str(run))
        r=dict(host=h,rule_type="full",published_rule=False,utls_complete=True,retirement_operation_id=reg["domains"][h]["operation_id"],
               last_checked_at=day+"T01:00:00+00:00",verdict=verdict,asn_verdicts={a:verdict for a in asns},
               cycle_evidence=asns,direct_reasons=["direct_traffic_candidate"] if reason else [])
        return record(s,reg,report,r,seeds=set(),traffic={h:"documented current DIRECT"})

    def test_due_and_two_cycles_preserve_applied_history(self):
        s,reg,h=self.fixture();original=deepcopy(s["domains"][h])
        self.assertEqual(due_hosts(reg,s,"2027-01-01"),[])
        self.assertEqual(due_hosts(reg,s,"2027-01-02"),[h])
        self.assertTrue(self.observe(s,reg,h,"2027-01-02",10))
        self.assertFalse(self.observe(s,reg,h,"2027-01-02",10))
        self.assertEqual(due_hosts(reg,s,"2027-01-03"),[h])
        self.assertTrue(self.observe(s,reg,h,"2027-01-03",11))
        validate_state(s)
        self.assertEqual(s["recovery_observations"][h]["status"],"ready_for_recovery")
        self.assertEqual(s["domains"][h],original)
        cats={k:dict(domain=[],domain_suffix=[]) for k in CATEGORIES}
        p=shadow_plan(reg,s,cats,{},set(),"2027-01-03",seeds=set(),traffic={h:"current"})
        self.assertFalse(p["authorization"])
        self.assertEqual(p["proposals"][0]["rule"],"full:"+h)
        self.assertFalse(shadow_plan(reg,s,cats,{},set(),"2027-01-03",seeds=set(),traffic={})["proposals"])
        self.assertFalse(shadow_plan(reg,s,cats,{},set(),"2027-01-04",seeds=set(),traffic={h:"current"})["proposals"])

    def test_negative_or_no_relevance_resets_and_defers(self):
        for positive,reason in [(False,True),(True,False)]:
            s,reg,h=self.fixture()
            self.observe(s,reg,h,"2027-01-02",10)
            self.observe(s,reg,h,"2027-01-03",11,positive=positive,reason=reason)
            validate_state(s)
            self.assertEqual(s["recovery_observations"][h]["status"],"retired_waiting")
            self.assertEqual(due_hosts(reg,s,"2027-01-16"),[])
            self.assertEqual(due_hosts(reg,s,"2027-01-17"),[h])

    def test_infra_is_not_recovery(self):
        s,reg,h=self.fixture()
        self.observe(s,reg,h,"2027-01-02",10,override="INFRA_EXPECTED")
        self.assertEqual(s["recovery_observations"][h]["status"],"retired_waiting")

    def test_state_update_matches_registry_record(self):
        from domain_verification_state import update
        s,reg,h=self.fixture()
        expected=deepcopy(s)
        self.observe(expected,reg,h,"2027-01-02",10)
        asns={str(n):dict(verdict="ALIVE_RU",dns=True,tls=True,ip="1.1.1.1",
              exit_ip=ip,sha256="b"*64,final_host=h,http=200,error=None,tls_trust_store="system")
              for n,ip in [(123,"8.8.8.8"),(456,"9.9.9.9")]}
        row=dict(host=h,cohort="retired_recovery",rule_type="full",published_rule=False,
                 utls_complete=True,retirement_operation_id=reg["domains"][h]["operation_id"],
                 last_checked_at="2027-01-02T01:00:00+00:00",verdict="ALIVE_RU",
                 asn_verdicts={a:"ALIVE_RU" for a in asns},cycle_evidence=asns,
                 direct_reasons=["direct_traffic_candidate"])
        report=dict(schema_version=2,event="schedule",cycle_key="2027-01-02",evidence_contract=2,
                    source_sha="c"*40,plan_sha256="d"*64,source_run="10",errors=[],skipped=[],
                    targets=1,utls_complete=1,rows=[row])
        updated,changed=update(s,report,lambda _:None,retirement_registry=reg,seeds=set(),
                               traffic={h:"documented current DIRECT"})
        self.assertEqual(changed,[h])
        self.assertEqual(updated["recovery_observations"],expected["recovery_observations"])
        self.assertNotIn("recovery_observations",s)
