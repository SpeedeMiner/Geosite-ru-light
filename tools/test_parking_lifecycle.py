import unittest
from unittest.mock import patch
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

    def test_registration_scope_shortlist_uses_native_go_selection(self):
        import json
        from parking_lifecycle import parking_scope_hosts
        domains={
            "z.example.net":dict(quarantine_status="ready_for_parked_exclusion",rule_type="full:",
                cycle_key="2026-12-19",last_run_id="123"),
            "a.example.net":dict(quarantine_status="ready_for_parked_exclusion",rule_type="full:",
                cycle_key="2026-12-19",last_run_id="123"),
            "stale.example.net":dict(quarantine_status="ready_for_parked_exclusion",rule_type="full:",
                cycle_key="2026-12-18",last_run_id="123"),
        }
        def native(command,mode,*,raw):
            self.assertEqual((command,mode),("vpn-effective-plan","parking-scope-select"))
            request=json.loads(raw)
            self.assertEqual(request["run_id"],"123")
            self.assertEqual(request["day"],"2026-12-19")
            self.assertEqual(request["missing"],["z.example.net"])
            self.assertEqual(request["pending"],["stale.example.net"])
            self.assertEqual(set(request["domains"]["a.example.net"]),
                             {"quarantine_status","rule_type","cycle_key","last_run_id","has_scope"})
            return b'["a.example.net"]'
        with patch("discovery_cursor_artifact.native",side_effect=native):
            self.assertEqual(parking_scope_hosts(domains,{"z.example.net"},{"stale.example.net"},
                                                 "2026-12-19","123"),["a.example.net"])

    def test_registration_scope_uses_native_boundary_and_is_cached(self):
        from parking_lifecycle import _native_scope_valid, valid_scope
        _native_scope_valid.cache_clear()
        scope=dict(cycle_key="2026-12-19",run_id=123,registration=dict(
            registrable_domain="example.net",status="registered",
            dns=dict(status="delegated",answers=[dict(ns="ns1.example.net",ip="1.1.1.1",
                rcode="NOERROR",ns_referral=True)]),
            rdap=dict(status="registered",http=200,
                url="https://rdap.example.net/domain/example.net")))
        row=dict(domain="old.example.net",cycle_key="2026-12-19",last_run_id="123",
                 parking_scope=scope)
        with patch("promotion_transaction_journal.journal_release",return_value=True) as native:
            self.assertTrue(valid_scope(row,root_for=lambda _:"example.net"))
            self.assertTrue(valid_scope(row,root_for=lambda _:"example.net"))
            native.assert_called_once()
            mode=native.call_args.args[0]
            request=native.call_args.kwargs
            self.assertEqual(mode,"evidence-scope")
            self.assertEqual(set(request),{"host","cycle_key","run_id","scope"})
            self.assertEqual(request["host"],"old.example.net")
            self.assertEqual(request["run_id"],"123")
        _native_scope_valid.cache_clear()

    def test_registration_scope_fails_closed_on_go_failure_or_root_conflict(self):
        from parking_lifecycle import _native_scope_valid, valid_scope
        _native_scope_valid.cache_clear()
        scope=dict(cycle_key="2026-12-19",run_id="123",registration=dict(
            registrable_domain="example.net",status="registered",
            dns=dict(status="delegated",answers=[dict(ns="ns1.example.net",ip="1.1.1.1",
                rcode="NOERROR",ns_referral=True)]),
            rdap=dict(status="registered",http=200,
                url="https://rdap.example.net/domain/example.net")))
        row=dict(domain="old.example.net",cycle_key="2026-12-19",last_run_id="123",
                 parking_scope=scope)
        with patch("promotion_transaction_journal.journal_release",return_value=False):
            self.assertFalse(valid_scope(row))
        with patch("promotion_transaction_journal.journal_release") as native:
            self.assertFalse(valid_scope(row,root_for=lambda _:"other.net"))
            native.assert_not_called()
        _native_scope_valid.cache_clear()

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
