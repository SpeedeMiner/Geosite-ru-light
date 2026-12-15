import unittest
from parking_lifecycle import REGISTRY_SHA, update_parking, validate_parking, observation
from domain_verification_state import verified_cycle
from datetime import date,timedelta

def cycle(day,run):
    p=dict(registry_sha256=REGISTRY_SHA,categories=["dns_ns","html_content"],strong_page=True,fingerprints=["expired_ru","registrar_parking_dns"])
    return dict(cycle_key=day,checked_at=day+"T01:00:00+00:00",run_id=str(run),source_sha="a"*40,verdict="PARKED",
                asns={str(n):dict(verdict="PARKED",dns=True,tls=True,ip="1.1.1.1",exit_ip=ip,sha256="b"*64,parking=dict(p))
                      for n,ip in [(123,"8.8.8.8"),(456,"9.9.9.9")]})

def row(c):
    return dict(cycle_key=c["cycle_key"],last_run_id=c["run_id"],last_asns=list(c["asns"]),last_status="PARKED",quarantine_status="quarantined")

class ParkingLifecycleTest(unittest.TestCase):
    def apply(self,c,prev=None,eligible=True):
        r=row(c)
        update_parking(r,prev,c,eligible=eligible,continuous=bool(prev),verify=verified_cycle)
        validate_parking(r,verified_cycle)
        return r

    def test_three_cycles(self):
        r=None
        for i in range(3):
            r=self.apply(cycle((date(2026,12,1)+timedelta(days=9*i)).isoformat(),i+1),r)
            self.assertEqual(r["consecutive_parking_cycles"],i+1)
            self.assertEqual(r["quarantine_status"],"ready_for_parked_exclusion")
        self.assertEqual(r["quarantine_status"],"ready_for_parked_exclusion")
        self.assertTrue(r["parking_shadow_only"])

    def test_replay_gap_and_invalid(self):
        c=cycle("2026-12-01",1);r=self.apply(c)
        for n in [cycle("2026-12-01",2),cycle("2026-12-19",3),cycle("2026-12-10",1)]:
            self.assertEqual(self.apply(n,r)["consecutive_parking_cycles"],1)
        self.assertNotIn("parking_receipts",self.apply(c,r,False))
        c["asns"]["123"]["parking"]["categories"]=["ip_asn","html_content"]
        self.assertNotIn("parking_receipts",self.apply(c))
        n=row(c);n["quarantine_status"]="ready_for_parked_exclusion"
        with self.assertRaises(ValueError):
            validate_parking(n,verified_cycle)

    def test_observation(self):
        url="https://example.com/"
        h=dict(url=url,tcp=True,tls=True,tls_verified=True,tls_trust_store="system",http=200,
               headers={},body_sample="Срок регистрации домена истёк",dns_ns=["ns1.expired.reg.ru"])
        ev=dict(host="example.com",final_url=url,hops=[h])
        self.assertIsNotNone(observation(ev))
        h["truncated"]=True
        self.assertIsNone(observation(ev))
        h["truncated"]=False
        ev["host"]="api.example.com"
        self.assertIsNone(observation(ev))
