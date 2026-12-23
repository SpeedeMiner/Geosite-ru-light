import unittest
from parking_retirement_plan import shadow_plan
from test_parking_lifecycle import cycle,row
from parking_lifecycle import update_parking
from domain_verification_state import verified_cycle
from locked_geosite_inputs import CATEGORIES

class ParkingPlanTest(unittest.TestCase):
    def fixture(self):
        r=None
        for i,day in enumerate(("2026-12-01","2026-12-10","2026-12-19")):
            c=cycle(day,i+1);n=row(c)
            update_parking(n,r,c,eligible=True,continuous=bool(r),verify=verified_cycle)
            r=n
        host="old.example.net"
        r.update(domain=host,rule_type="full:",source="unknown_rotation",
                 published_rule=True,consecutive_success_cycles=0,consecutive_failure_cycles=0,
                 last_checked_at=r["parking_last_seen_at"])
        r["parking_scope"]=dict(cycle_key=r["cycle_key"],run_id=r["last_run_id"],registration=dict(
            registrable_domain="example.net",status="registered",
            dns=dict(status="delegated",answers=[dict(ns="ns.test.net",ip="1.1.1.1",rcode="NOERROR",ns_referral=True)]),
            rdap=dict(status="registered",http=200,url="https://rdap.example.net/domain/example.net")))
        s=dict(schema_version=2,domains={host:r})
        cats={k:dict(domain=[],domain_suffix=[]) for k in CATEGORIES}
        cats["RU"]["domain"]=[host,"api."+host]
        return s,cats,host

    def plan(self,s,c,**kwargs):
        options=dict(golden=(),root_for=lambda h:"example.net",sources=lambda h:["local/ru.txt"])
        options.update(kwargs)
        return shadow_plan(s,c,{},set(),dict(schema_version=1,domains={}),"2026-12-19",**options)

    def test_exact_shadow_only(self):
        s,c,h=self.fixture()
        p=self.plan(s,c)
        self.assertFalse(p["authorization"])
        self.assertEqual(p["proposals"][0]["rule"],"full:"+h)
        self.assertEqual(p["proposals"][0]["registry_entry"]["next_review_on"],"2027-01-02")
        self.assertEqual(p["holds"],[])

    def test_suffix_and_protected_hold(self):
        s,c,h=self.fixture()
        self.assertEqual(self.plan(s,c,golden=[h])["holds"][0]["reason"],"parking_protected_or_reviewed")
        self.assertEqual(self.plan(s,c,sources=lambda h:[])["holds"][0]["reason"],"parking_missing_original_sources")
        c["RU"]["domain_suffix"]=["example.net"]
        self.assertEqual(self.plan(s,c)["holds"][0]["reason"],"parking_not_exact_published_or_covered_by_parent")
        s["domains"][h]["rule_type"]="domain:"
        self.assertEqual(self.plan(s,c)["holds"][0]["reason"],"parking_suffix_requires_scope_review")

    def test_fingerprint_mismatch_and_staleness(self):
        s,c,h=self.fixture()
        s["domains"][h]["parking_receipts"][0]["asns"]["123"]["parking"]["fingerprints"]=["expired_ru"]
        self.assertFalse(self.plan(s,c)["proposals"])
        s["domains"][h]["cycle_key"]="2026-12-18"
        self.assertEqual(self.plan(s,c)["holds"][0]["reason"],"parking_stale_cycle")

    def test_scope_requires_fresh_independent_registry(self):
        s,c,h=self.fixture()
        r=s["domains"][h]
        r["parking_scope"]["registration"].pop("rdap")
        self.assertEqual(self.plan(s,c)["holds"][0]["reason"],"parking_scope_requires_fresh_dns_and_rdap")
        s,c,h=self.fixture()
        s["domains"][h]["parking_scope"]["cycle_key"]="2026-12-18"
        self.assertFalse(self.plan(s,c)["proposals"])
