import unittest
from copy import deepcopy

from maintenance_closure import observation, valid_receipt, current_streak
from domain_verification_state import verified_cycle
from publish_maintenance_prs import parking_dossier, hold_dossier


def sample():
    url="https://vendor.net/"
    return {"host":"vendor.net","final_url":url,"hops":[{"url":url,"tcp":True,"tls":True,
        "tls_verified":True,"tls_trust_store":"system","truncated":False,
        "http":410,"headers":{"content-type":"text/html"},
        "body_sample":"<html><body>Этот сервис завершил свою работу.</body></html>",
        "dns_ns":["ns1.parkingcrew.net"]}]}


def receipt(day,run):
    proof={"verdict":"UNKNOWN","dns":True,"tls":True,"ip":"8.8.8.8","http":410,
           "error":None,"first_tls_trust_store":"system","sha256":"a"*64,
           "service_closed":observation(sample())}
    return {"cycle_key":day,"checked_at":day+"T02:00:00Z","run_id":str(run),
            "source_sha":"b"*40,"verdict":"UNKNOWN","reasons":[],
            "asns":{"123":dict(proof,exit_ip="8.8.4.4"),"456":dict(proof,exit_ip="1.1.1.1")}}


class ClosureTests(unittest.TestCase):
    def test_three_independent_types_and_reject_weak_or_redirected(self):
        obs=sample()
        self.assertEqual(observation(obs)["dns_categories"],["dns_ns"])
        for key,value in (("http",200),("http",503),("truncated",True),("dns_ns",[]),
                          ("tls_verified",False),("body_sample","<html>Gone</html>"),
                          ("url","https://other.net/")):
            other=deepcopy(obs)
            other["hops"][0][key]=value
            self.assertIsNone(observation(other),key)
    def test_one_current_verified_ru_cycle_requires_every_asn(self):
        cycles=[receipt("2026-12-01",1),receipt("2026-12-10",2)]
        row={"last_status":"UNKNOWN","cycle_key":"2026-12-10","last_run_id":"2","last_asns":["123","456"],
             "failure_receipts":cycles}
        self.assertTrue(valid_receipt(cycles[0],verified_cycle))
        self.assertEqual(current_streak(row,"2026-12-10",verified_cycle),cycles[-1:])
        self.assertEqual(current_streak(dict(row,failure_receipts=cycles[-1:]),"2026-12-10",verified_cycle),cycles[-1:])
        bad=deepcopy(row)
        bad["failure_receipts"][1]["asns"]["456"].pop("service_closed")
        self.assertIsNone(current_streak(bad,"2026-12-10",verified_cycle))
        self.assertIsNone(current_streak(row,"2026-12-11",verified_cycle))
    def test_closed_suffix_dossier_uses_common_child_and_protection_gate(self):
        cycles=[receipt("2026-12-01",1),receipt("2026-12-10",2)]
        row={"domain":"vendor.net","rule_type":"domain:","source":"unknown_rotation",
             "last_status":"UNKNOWN","cycle_key":"2026-12-10","last_run_id":"2",
             "last_asns":["123","456"],"failure_receipts":cycles}
        cats={"RU":{"domain_suffix":["vendor.net"]}}
        approved={"domain":set(),"domain_suffix":{"vendor.net"}}
        kwargs=dict(root_for=lambda h:h,scope_checker=lambda h:self.fail("scope"),
                    child_checker=lambda h:self.fail("dns"))
        rows,holds=parking_dossier({"domains":{"vendor.net":row}},cats,approved,{},set(),
                                    {"vendor.net","api.vendor.net"},"2026-12-10",**kwargs)
        self.assertEqual(rows,[])
        self.assertEqual(holds[0]["evidence_kind"],"SERVICE_CLOSED")
        self.assertEqual(holds[0]["reason"],"known_descendants_require_independent_review")
        self.assertEqual(len(holds[0]["closure_receipts"]),2)
        # One current observation is enough; no need for the older receipt.
        row["failure_receipts"]=cycles[-1:]
        from publish_maintenance_prs import CHILD_LABELS,DNS_RESOLVERS
        registry={"registrable_domain":"vendor.net","status":"registered",
                  "dns":{"status":"delegated","answers":[{"rcode":"NOERROR","ns":["ns.vendor.net"],"ip":"8.8.8.8","aa":True}]},
                  "rdap":{"url":"https://rdap.vendor.net/domain/vendor.net","status":"registered","http":200}}
        children=[{"host":label+".vendor.net","resolver":server,"status":"nxdomain_soa"}
                  for label in CHILD_LABELS for server in DNS_RESOLVERS]
        ready,holds=parking_dossier({"domains":{"vendor.net":row}},cats,approved,{},set(),
                                    {"vendor.net"},"2026-12-10",root_for=lambda h:h,
                                    scope_checker=lambda h:{"vendor.net":registry},child_checker=lambda h:children)
        self.assertEqual(holds,[])
        self.assertEqual(ready[0]["decision"],"manual_review_only")
        self.assertEqual(ready[0]["target"],"internal/ruretired/parked.go")
        self.assertEqual(ready[0]["evidence_kind"],"SERVICE_CLOSED")
        self.assertEqual(ready[0]["rule"],"domain:vendor.net")
        from publish_maintenance_prs import suffix_dossier
        hosts=["h%d.vendor.net"%i for i in range(5)]
        proposals=suffix_dossier({"RU":{"domain":hosts}},{"domain":set(hosts),"domain_suffix":set()},{},set(),
                                 {"suffix_proposals":[{"rule":"domain:vendor.net"}]},root_for=lambda h:"vendor.net",
                                 shared_zone=lambda h:False,weekly_holds={"vendor.net"})
        self.assertEqual(proposals[0]["decision"],"hold_protected_scope")

    def test_hold_requires_manual_observation_provenance(self):
        cycles=[receipt("2026-12-09",1),receipt("2026-12-10",2)]
        for c in cycles:
            c["verdict"]="ALIVE_RU"
            c["manual_hold"]=True
            for p in c["asns"].values():
                p["verdict"]="ALIVE_RU"
                p.pop("service_closed")
        row={"source":"external_candidate","last_status":"ALIVE_RU","cycle_key":"2026-12-10",
             "last_run_id":"2","last_asns":["123","456"],"success_receipts":cycles}
        state={"domains":{"vendor.net":row}}
        self.assertEqual(len(hold_dossier(state,{"vendor.net":"hold"},"2026-12-10")[0]),1)
        go=hold_dossier(state,{},"2026-12-10",{"vendor.net"})[0]
        self.assertEqual(go[0]["review_origin"],"reviewedWeeklyHeldRoots")
        cycles[0].pop("manual_hold")
        self.assertEqual(hold_dossier(state,{"vendor.net":"hold"},"2026-12-10")[0],[])


if __name__=="__main__":
    unittest.main()
