import unittest
from datetime import date,timedelta
from domain_verification_state import empty,update
from check_domain_registration import check

def report(week,run,verdicts,cohort="weekly_unknown"):
    return dict(schema_version=2,event="schedule",errors=[],skipped=[],utls_complete=1,targets=1,
        source_run=str(run),week_key=week.isoformat(),rows=[dict(host="example.com",cohort=cohort,
        rule_type="full",utls_complete=True,asn_verdicts=verdicts,last_checked_at=week.isoformat()+"T00:15:00Z")])
def registry(status):
    return lambda host:{"status":status,"registrable_domain":host}

class QuarantineTest(unittest.TestCase):
    def test_two_successes_and_idempotence(self):
        week=date(2026,12,7); v={"1":"ALIVE_RU","2":"ALIVE_RU"}
        a=report(week,1,v,"weekly_delta")
        s,changed=update(empty(),a,registry("registered"))
        self.assertEqual(changed,["example.com"])
        same,changed=update(s,report(week,2,v,"weekly_delta"),registry("registered"))
        self.assertEqual(same,s);self.assertEqual(changed,[])
        s,_=update(s,report(week+timedelta(days=7),3,v,"weekly_delta"),registry("registered"))
        self.assertEqual(s["domains"]["example.com"]["consecutive_success_cycles"],2)
        self.assertEqual(s["domains"]["example.com"]["quarantine_status"],"ready_for_promotion")
    def test_three_unknown_cycles(self):
        week=date(2026,12,7);v={"1":"UNKNOWN","2":"UNKNOWN"}
        calls=[]
        def absent(host):
            calls.append(host);return {"status":"unregistered"}
        s=empty()
        for i in range(3):
            s,_=update(s,report(week+timedelta(days=63*i),i+1,v),absent)
        self.assertEqual(calls,["example.com"])
        self.assertEqual(s["domains"]["example.com"]["quarantine_status"],"ready_for_unregistered_exclusion")
        self.assertEqual(s["domains"]["example.com"]["last_status"],"UNREGISTERED")
        s,_=update(s,report(week+timedelta(days=189),4,v),registry("registered"))
        self.assertEqual(s["domains"]["example.com"]["quarantine_status"],"quarantined")
    def test_conflict_and_missing_cycle(self):
        week=date(2026,12,7);v={"1":"ALIVE_RU","2":"ALIVE_RU"}
        s,_=update(empty(),report(week,1,v,"weekly_delta"),registry("registered"))
        s,_=update(s,report(week+timedelta(days=7),2,{"1":"ALIVE_RU","2":"INFRA_EXPECTED"},"weekly_delta"),registry("registered"))
        self.assertEqual(s["domains"]["example.com"]["consecutive_success_cycles"],0)
        self.assertEqual(s["domains"]["example.com"]["quarantine_status"],"quarantined")
        s,_=update(s,report(week+timedelta(days=21),3,v,"weekly_delta"),registry("registered"))
        self.assertEqual(s["domains"]["example.com"]["consecutive_success_cycles"],1)
        bad=report(week,1,v);bad["event"]="workflow_dispatch"
        with self.assertRaises(ValueError):update(empty(),bad,registry("registered"))
    def test_registration_combinations(self):
        def probe(dns,rdap,whois):
            return check("a.example.com",root_for=lambda h:"example.com",
                         dns_check=lambda h:{"status":dns},rdap_check=lambda h,s:{"status":rdap},
                         whois_check=lambda h:{"status":whois},services_for=lambda:{})
        self.assertEqual(probe("absent","absent","inconclusive")["status"],"unregistered")
        self.assertEqual(probe("absent","no_bootstrap","absent")["status"],"unregistered")
        self.assertEqual(probe("absent","registered","absent")["status"],"registered")
        self.assertEqual(probe("inconclusive","absent","absent")["status"],"inconclusive")
        self.assertEqual(probe("absent","inconclusive","absent")["status"],"inconclusive")

    def test_external_failure_and_deferred_budget(self):
        week=date(2026,12,7);v={"1":"UNKNOWN","2":"UNKNOWN"}
        s=empty();calls=[]
        def absent(host):
            calls.append(host)
            return {"status":"unregistered"}
        for i in range(3):
            raw=report(week+timedelta(days=7*i),i+1,v,"weekly_delta")
            row=raw["rows"][0]
            raw["rows"]=[dict(row,host=f"host{n}.example.com") for n in range(41)]
            raw["targets"]=raw["utls_complete"]=41
            s,_=update(s,raw,absent)
        self.assertEqual(len(calls),40)
        self.assertEqual(sum(r.get("registration_pending",False) for r in s["domains"].values()),1)
        before=s
        s,changed=update(s,raw,absent)
        self.assertEqual(s,before);self.assertEqual(changed,[]);self.assertEqual(len(calls),40)
        next_run=report(week+timedelta(days=21),4,v,"weekly_delta")
        s,_=update(s,next_run,absent)
        self.assertEqual(len(calls),41)
        self.assertEqual(sum(r["quarantine_status"]=="ready_for_unregistered_exclusion" for r in s["domains"].values()),41)
