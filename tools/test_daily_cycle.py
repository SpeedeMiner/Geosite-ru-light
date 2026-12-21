import unittest
from datetime import date,timedelta
from domain_verification_state import update,empty,validate
from test_domain_verification_state import report,registry
from weekly_run import cycle_date
from test_auto_promotion import categories,cycle
from apply_auto_promotion import plan

DAY=date(2026,12,7)
def daily(day,run,verdict="ALIVE_RU",cohort="weekly_delta",hour="01:00:00"):
    r=report(day,run,{"1":verdict,"2":verdict},cohort)
    r["cycle_key"]=r.pop("week_key")
    r["rows"][0]["last_checked_at"]=day.isoformat()+"T"+hour+"Z"
    return r

class DailyCycleTests(unittest.TestCase):
    def test_legacy_schema(self):
        self.assertEqual(cycle_date(DAY+timedelta(days=1)),DAY+timedelta(days=1))
        s,_=update(empty(),report(DAY,1,{"1":"ALIVE_RU","2":"ALIVE_RU"},"weekly_delta"),registry("registered"))
        s["schema_version"]=2
        validate(s)
        old=s["domains"]["example.com"]
        s,_=update(s,daily(DAY,2),registry("registered"))
        r=s["domains"]["example.com"]
        self.assertEqual(r["legacy_weekly"],old)
        self.assertEqual(r["consecutive_success_cycles"],1)
    def test_same_day_replace_and_20_hours(self):
        s,_=update(empty(),daily(DAY,1,hour="05:00:00"),registry("registered"))
        s,_=update(s,daily(DAY,2,hour="10:00:00"),registry("registered"))
        self.assertEqual(s["domains"]["example.com"]["consecutive_success_cycles"],1)
        s2,changed=update(s,daily(DAY+timedelta(days=1),3,hour="01:00:00"),registry("registered"))
        self.assertEqual(s2["domains"],s["domains"]);self.assertFalse(changed)
        self.assertEqual(s2["daily_plan"]["cycle_key"],(DAY+timedelta(days=1)).isoformat())
        s=s2
        s,_=update(s,daily(DAY+timedelta(days=1),4,hour="10:00:00"),registry("registered"))
        self.assertEqual(s["domains"]["example.com"]["consecutive_success_cycles"],2)
        for i in range(2):
            s,_=update(s,daily(DAY+timedelta(days=1),5+i,"UNKNOWN",hour=str(11+i)+":00:00"),registry("registered"))
            r=s["domains"]["example.com"]
            self.assertEqual((r["consecutive_success_cycles"],r["consecutive_failure_cycles"]),(0,1))
    def test_partial_preserves_streak_and_same_day_retry(self):
        import copy
        s,_=update(empty(),daily(DAY,1,hour="10:00:00"),registry("registered"))
        before=copy.deepcopy(s["domains"]["example.com"])
        r=daily(DAY+timedelta(days=1),2)
        template=r["rows"][0]
        r["rows"]=[dict(copy.deepcopy(template),host=f"good{i}.example.net") for i in range(11)]
        missing=[dict(host="example.com",cohort="weekly_delta",type="full")]+[
            dict(host=f"miss{i}.example.net",cohort="weekly_delta",type="full") for i in range(9)]
        r.update(targets=21,complete=11,utls_complete=11,batch_count=2,evidence_contract=2,
                 plan_sha256="a"*64,status="warning",incomplete_shards=[dict(batch_index=1,targets=missing)])
        s,_=update(s,r,registry("registered"))
        self.assertEqual(s["domains"]["example.com"],before)
        self.assertEqual(len(s["daily_plan"]["candidates"]),21)
        self.assertIn("example.com",s["vpn_pending"])
        # A valid pair observed too early must not clear pending membership.
        s,_=update(s,daily(DAY+timedelta(days=1),3,hour="02:00:00"),registry("registered"))
        self.assertIn("example.com",s["vpn_pending"])
        self.assertEqual(s["domains"]["example.com"],before)
        s,_=update(s,daily(DAY+timedelta(days=1),4,hour="10:00:00"),registry("registered"))
        self.assertEqual(s["domains"]["example.com"]["consecutive_success_cycles"],2)
        self.assertNotIn("example.com",s["vpn_pending"])

    def test_unknown_27_elapsed_days(self):
        s=empty();calls=[]
        def check(h):
            calls.append(h);return {"status":"unregistered","registrable_domain":h}
        for i in range(4):
            s,_=update(s,daily(DAY+timedelta(days=9*i),i+1,"UNKNOWN","weekly_unknown"),check)
            if i<3:self.assertFalse(calls)
        self.assertEqual(calls,["example.com"])
        self.assertEqual(s["domains"]["example.com"]["consecutive_failure_cycles"],4)
    def test_daily_promotion_needs_fresh_receipts(self):
        s=empty()
        for i in range(2):
            r=daily(DAY+timedelta(days=i),i+1)
            r["source_sha"]="a"*40
            r["rows"][0].update(cycle_evidence=cycle(i)["asns"],direct_reasons=["trusted_external_ru_feed"])
            s,_=update(s,r,registry("registered"))
            if i == 0:
                self.assertFalse(plan(s,categories(),{},set(),set(),{},DAY.isoformat(),daily=True,root_for=lambda h:h)["promotions"])
        p=plan(s,categories(),{},set(),set(),{},(DAY+timedelta(days=1)).isoformat(),daily=True,root_for=lambda h:h)
        self.assertEqual(len(p["promotions"]),1)
        self.assertIn("cycle_key",p)
        s["domains"]["example.com"]["success_receipts"][0]["checked_at"]=DAY.isoformat()+"T23:00:00+00:00"
        self.assertFalse(plan(s,categories(),{},set(),set(),{},(DAY+timedelta(days=1)).isoformat(),daily=True,root_for=lambda h:h)["promotions"])

    def test_receipt_reconciliation_daily_and_legacy(self):
        import json
        from unittest.mock import patch
        from apply_auto_promotion import reconcile_receipts,RECEIPT_DIR
        tip="b"*40;commit="c"*40;path=RECEIPT_DIR+"/"+tip+".json"
        state={"domains":{"example.com":{"quarantine_status":"promoted","applied_commit":commit}}}
        for field in ("cycle_key","week_key"):
            receipt={"schema_version":1,field:DAY.isoformat(),"state_tip":tip,"dry_run":False,
                "validation":"full_build_and_semantic_gate_passed","validated_dat_sha256":"d"*64,
                "promotions":[{"host":"example.com"}],"exclusions":[]}
            rows=[dict(path=path,commit=commit,content=json.dumps(receipt))]
            with patch("apply_auto_promotion.receipt_inventory",return_value=rows), patch("apply_auto_promotion.git",return_value=""):
                self.assertEqual(reconcile_receipts("a"*40,state)[DAY.isoformat()],{"promotions":1,"exclusions":0})
            with patch("apply_auto_promotion.receipt_inventory",return_value=rows):
                with self.assertRaisesRegex(ValueError,"incomplete main -> state"):
                    reconcile_receipts("a"*40,{"domains":{}})

    def test_daily_membership_can_expand_without_duplicate_credit(self):
        first=daily(DAY,1)
        s,_=update(empty(),first,registry("registered"))
        self.assertEqual(s["daily_plan"],{"cycle_key":DAY.isoformat(),"candidates":["example.com"]})
        replay=daily(DAY,2,hour="02:00:00")
        replay["rows"][0]["host"]="other.example.net"
        s,_=update(s,replay,registry("registered"))
        self.assertEqual(s["daily_plan"]["candidates"],["other.example.net"])
        self.assertEqual(s["domains"]["example.com"]["consecutive_success_cycles"],1)
        self.assertEqual(s["domains"]["other.example.net"]["consecutive_success_cycles"],1)
        s,_=update(s,replay,registry("registered"))
        self.assertEqual(s["domains"]["other.example.net"]["consecutive_success_cycles"],1)
        next_day=daily(DAY+timedelta(days=1),3)
        next_day["rows"][0]["host"]="other.example.net"
        s,_=update(s,next_day,registry("registered"))
        self.assertEqual(s["daily_plan"]["candidates"],["other.example.net"])


    def test_daily_registry_retry_cooldown_and_fresh_exclusion(self):
        for status,delay in (("inconclusive",3),("registered",7)):
            with self.subTest(status=status):
                calls=[]
                def probe(host):
                    calls.append(host)
                    return {"status":status if len(calls)==1 else "unregistered"}
                state=empty()
                for i in range(3):
                    state,_=update(state,daily(DAY+timedelta(days=i),i+1,"UNKNOWN"),probe)
                row=state["domains"]["example.com"]
                self.assertEqual(len(calls),1)
                self.assertEqual(row["registration_retry"]["next_cycle"],
                                 (DAY+timedelta(days=2+delay)).isoformat())
                for i in range(3,2+delay):
                    state,_=update(state,daily(DAY+timedelta(days=i),i+1,"UNKNOWN"),probe)
                    row=state["domains"]["example.com"]
                    self.assertEqual(len(calls),1)
                    self.assertTrue(row["candidate_registration_pending"])
                    self.assertNotIn("registration",row)
                    self.assertEqual(row["quarantine_status"],"quarantined")
                state,_=update(state,daily(DAY+timedelta(days=2+delay),100,"UNKNOWN"),probe)
                self.assertEqual(len(calls),2)
                row=state["domains"]["example.com"]
                self.assertEqual(row["quarantine_status"],"evicted")
                self.assertNotIn("registration_retry",row)

    def test_registry_retry_reset_on_positive_evidence(self):
        calls=[]
        def probe(host):
            calls.append(host)
            return {"status":"registered"}
        state=empty()
        for i in range(3):
            state,_=update(state,daily(DAY+timedelta(days=i),i+1,"UNKNOWN"),probe)
        state,_=update(state,daily(DAY+timedelta(days=3),4),probe)
        self.assertNotIn("registration_retry",state["domains"]["example.com"])
        for i in range(4,7):
            state,_=update(state,daily(DAY+timedelta(days=i),i+1,"UNKNOWN"),probe)
        self.assertEqual(len(calls),2)

    def test_registry_retry_hint_cannot_authorize_or_extend_interval(self):
        state=empty()
        for i in range(3):
            state,_=update(state,daily(DAY+timedelta(days=i),i+1,"UNKNOWN"),registry("inconclusive"))
        row=state["domains"]["example.com"]
        row["registration_retry"]["next_cycle"]="2099-01-01"
        with self.assertRaisesRegex(ValueError,"retry interval"):
            validate(state)


    def test_same_day_registry_retry_does_not_repeat_or_credit(self):
        state=empty()
        calls=[]
        def probe(host):
            calls.append(host)
            return {"status":"inconclusive"}
        for i in range(3):
            state,_=update(state,daily(DAY+timedelta(days=i),i+1,"UNKNOWN"),probe)
        state,_=update(state,daily(DAY+timedelta(days=2),100,"UNKNOWN",hour="02:00:00"),probe)
        row=state["domains"]["example.com"]
        self.assertEqual(len(calls),1)
        self.assertEqual(row["consecutive_failure_cycles"],3)
        self.assertEqual(row["registration_retry"]["next_cycle"],(DAY+timedelta(days=5)).isoformat())
        self.assertNotIn("registration",row)
        self.assertTrue(row["candidate_registration_pending"])

    def test_archive_nine_day_rotation_remains_eligible(self):
        state=empty()
        calls=[]
        def probe(host):
            calls.append(host)
            return {"status":"inconclusive"}
        for i in range(5):
            state,_=update(state,daily(DAY+timedelta(days=9*i),i+1,"UNKNOWN","weekly_unknown"),probe)
        self.assertEqual(len(calls),2)
        self.assertEqual(state["domains"]["example.com"]["consecutive_failure_cycles"],5)

class P03StateTests(unittest.TestCase):
    def positive(self,day,run,reasons):
        r=daily(day,run)
        r["source_sha"]="a"*40
        r["rows"][0].update(cycle_evidence=cycle(run-1)["asns"],direct_reasons=reasons)
        return r

    def test_reason_intersection_and_legacy_reclassification(self):
        from copy import deepcopy
        s=empty()
        s,_=update(s,self.positive(DAY,1,["trusted_external_ru_feed"]),registry("registered"))
        s,_=update(s,self.positive(DAY+timedelta(days=1),2,["direct_traffic_candidate"]),registry("registered"))
        row=s["domains"]["example.com"]
        self.assertEqual(row["quarantine_status"],"active")
        self.assertEqual(row["eligibility_reason"],"verified_no_direct_reason")
        for i in range(9):
            h=f"legacy{i}.example.net"
            old=deepcopy(row)
            old.update(domain=h,quarantine_status="ready_for_promotion")
            for receipt in old["success_receipts"]:
                receipt["reasons"]=[]
            s["domains"][h]=old
        legacy=deepcopy(row)
        legacy.update(domain="gosuslugi.app",quarantine_status="ready_for_unregistered_exclusion",
                      last_status="UNREGISTERED",registration={"status":"unregistered"},
                      consecutive_success_cycles=0,consecutive_failure_cycles=3)
        s["domains"]["gosuslugi.app"]=legacy
        validate(s)
        s,_=update(s,self.positive(DAY+timedelta(days=2),3,["trusted_external_ru_feed"]),registry("registered"))
        self.assertEqual(s["domains"]["gosuslugi.app"]["quarantine_status"],"evicted")
        self.assertTrue(all(s["domains"][f"legacy{i}.example.net"]["quarantine_status"]=="active" for i in range(9)))
        self.assertFalse(plan(s,categories(),{},set(),set(),{},(DAY+timedelta(days=2)).isoformat(),daily=True,root_for=lambda h:h)["promotions"])

    def test_prohibited_receipts_and_replacement(self):
        s=empty()
        for i,verdict in enumerate(["PARKED","HTTPS_INVALID","GEO_OR_WAF_BLOCKED","HTTP_ONLY"]):
            r=daily(DAY+timedelta(days=i),i+1,verdict)
            r["rows"][0]["cycle_evidence"]={"1":{"reason":"ambiguous_http","http":403,"tls_trust_store":"system"}}
            s,_=update(s,r,registry("registered"))
        row=s["domains"]["example.com"]
        self.assertEqual(row["consecutive_prohibited_cycles"],4)
        self.assertEqual([r["verdict"] for r in row["prohibited_receipts"]],["HTTPS_INVALID","GEO_OR_WAF_BLOCKED","HTTP_ONLY"])
        s,_=update(s,daily(DAY+timedelta(days=3),10,"HTTPS_DOWNGRADE",hour="02:00:00"),registry("registered"))
        row=s["domains"]["example.com"]
        self.assertEqual(row["consecutive_prohibited_cycles"],4)
        self.assertEqual(row["prohibited_receipts"][-1]["verdict"],"HTTPS_DOWNGRADE")
        s,_=update(s,daily(DAY+timedelta(days=4),11,"UNKNOWN"),registry("registered"))
        self.assertEqual(s["domains"]["example.com"]["consecutive_prohibited_cycles"],0)
        self.assertEqual(len(s["domains"]["example.com"]["prohibited_receipts"]),3)

    def test_pinned_production_schema2_fixture(self):
        import json
        from pathlib import Path
        path=Path(__file__).resolve().parent.parent/"tests/fixtures/p03-state-schema2-2026-12-09.json"
        old=json.loads(path.read_text())
        validate(old)
        self.assertEqual(sum(row["quarantine_status"]=="ready_for_promotion" for row in old["domains"].values()),9)
        r=daily(date(2026,12,10),123,"UNKNOWN")
        r["rows"][0]["host"]="gosuslugi.app"
        new,changed=update(old,r,lambda h:self.fail("evicted row must not recheck"))
        self.assertEqual(len(changed),10)
        self.assertEqual(new["domains"]["gosuslugi.app"]["quarantine_status"],"evicted")
        self.assertTrue(all(row["quarantine_status"]=="active" and row["eligibility_reason"]=="verified_no_direct_reason"
                            for h,row in new["domains"].items() if h!="gosuslugi.app"))
        self.assertEqual(old["domains"]["gosuslugi.app"]["quarantine_status"],"ready_for_unregistered_exclusion")
        validate(new)

    def test_published_marker_requires_archive_streak(self):
        state=empty()
        calls=[]
        def absent(host):
            calls.append(host)
            return {"status":"unregistered","registrable_domain":host}
        for i in range(4):
            r=daily(DAY+timedelta(days=i*9),i+1,"UNKNOWN")
            r["rows"][0]["published_rule"]=True
            state,_=update(state,r,absent)
            if i<3:
                self.assertFalse(calls)
        row=state["domains"]["example.com"]
        self.assertEqual(row["quarantine_status"],"ready_for_unregistered_exclusion")
        self.assertEqual(calls,["example.com"])
        self.assertNotIn("candidate_registration_pending",row)

    def test_unproven_core_reason_never_becomes_ready(self):
        s=empty()
        for i in range(2):
            s,_=update(s,self.positive(DAY+timedelta(days=i),i+1,["ru_asn_ip"]),registry("registered"))
        self.assertEqual(s["domains"]["example.com"]["quarantine_status"],"active")
        self.assertEqual(s["domains"]["example.com"]["eligibility_reason"],"verified_no_direct_reason")

    def test_published_child_registry_absence_is_manual_only(self):
        state=empty()
        for i in range(4):
            r=daily(DAY+timedelta(days=9*i),i+1,"UNKNOWN","weekly_unknown")
            r["rows"][0]["host"]="sub.example.com"
            state,_=update(state,r,lambda h:{"status":"unregistered","registrable_domain":"example.com"})
        row=state["domains"]["sub.example.com"]
        self.assertEqual(row["quarantine_status"],"quarantined")
        self.assertEqual(row["eligibility_reason"],"unregistered_parent_scope")
        self.assertTrue(row["manual_removal_review"])
        self.assertFalse(row["registration_pending"])

    def test_delayed_published_registry_result_cannot_create_stale_ready(self):
        state=empty()
        for i in range(4):
            r=daily(DAY+timedelta(days=9*i),i+1,"UNKNOWN","weekly_unknown")
            state,_=update(state,r,registry("unregistered"),budget=0)
        self.assertTrue(state["domains"]["example.com"]["registration_pending"])
        r=daily(DAY+timedelta(days=28),5,"UNKNOWN")
        r["rows"][0]["host"]="another.example.net"
        state,_=update(state,r,registry("unregistered"))
        row=state["domains"]["example.com"]
        self.assertEqual(row["quarantine_status"],"quarantined")
        self.assertEqual(row["eligibility_reason"],"registration_requires_fresh_cycle")
        self.assertEqual(row["registration"]["status"],"unregistered")
        # A new complete archive cycle can still establish readiness.
        r=daily(DAY+timedelta(days=36),6,"UNKNOWN","weekly_unknown")
        state,_=update(state,r,registry("unregistered"))
        self.assertEqual(state["domains"]["example.com"]["quarantine_status"],"ready_for_unregistered_exclusion")
