import unittest
from contextlib import contextmanager
from weekly_vpn_admission import ExitAdmission
from weekly_vpn_budget import AttemptBudget, SKIP_CAP, select_pool, inject_budget, inject_discovery
from weekly_vpn_utls import finish_evidence_code


def server(ip, name=None):
    return {"server_ip": ip, "hostname": name or ip, "score": 0}


def info(asn, ip):
    return dict(asn=asn, ip=ip, country="RU", asn_conflict=False, verified_by_sources=2)


class BudgetTest(unittest.TestCase):
    def run_batch(self, candidates, outcomes, limit=6, required=2):
        admission = ExitAdmission()
        budget = AttemptBudget(admission, limit, required, clock=lambda: 0)
        attempted, restored = [], []

        @contextmanager
        def firewall(ip):
            try:
                yield
            finally:
                restored.append(ip)

        for candidate in budget.order(candidates, 360):
            ip = candidate["server_ip"]
            attempted.append(ip)
            provider = dict(CONNECTION_RESULT="CONNECT_OR_VERIFY_FAILED", TARGETS_TESTED=0)
            with firewall(ip):
                outcome = outcomes[ip]
                if outcome is not None:
                    asn, exit_ip, degraded = outcome
                    try:
                        admission.measure(info(asn, exit_ip), None, lambda: {"host": {}},
                            lambda probe, a, phase: {"status": "VPN_EXIT_DEGRADED"
                                if degraded and phase == "post" else "HEALTHY"})
                        provider.update(CONNECTION_RESULT="CONNECTED_RU_EGRESS", TARGETS_TESTED=1)
                    except ValueError:
                        pass
            budget.finish(candidate, provider, 1)
        self.assertEqual(restored, attempted)
        return budget, attempted, admission

    def test_incident_47759479739(self):
        ips = ["11.1.0.1","12.1.0.1","13.1.0.1","14.1.0.1",
               "15.1.0.1","16.1.0.1","17.1.0.1"]
        outcomes = dict(zip(ips, [(42038,"8.8.8.8",True),(12389,"1.1.1.1",False),
            None,(12389,"1.1.1.2",False),(12389,"1.1.1.3",False),
            (12389,"1.1.1.4",False),(35807,"9.9.9.9",False)]))
        b, attempted, a = self.run_batch(list(map(server,ips)),outcomes)
        self.assertEqual(attempted,ips)
        self.assertEqual(a.asns,{12389,35807})
        self.assertEqual(a.degraded,{42038})
        self.assertEqual((b.failed,b.charged,b.used_skips,b.degraded_skips,b.healthy),(2,4,3,0,2))
        self.assertEqual(b.stop_reason,"complete")

    def test_prefix_defer_and_one_server_once(self):
        ips=["11.1.0.1","11.1.0.2","11.1.32.1","12.1.0.1","12.1.0.2","13.1.0.1"]
        candidates=list(map(server,ips))
        pool,_=select_pool(candidates+[server(ips[0],"alias"),server("14.1.0.1",ips[0])],2,max_attempts=6)
        self.assertEqual(len(pool),6)
        outcomes={ips[0]:(42038,"8.8.8.8",True),ips[3]:(12389,"1.1.1.1",False),
                  ips[5]:(35807,"9.9.9.9",False)}
        b, attempted, _=self.run_batch(candidates,outcomes)
        self.assertEqual(attempted,[ips[0],ips[3],ips[5]])
        self.assertEqual(b.healthy,2)

    def test_fallback_prefix_and_degraded_skip(self):
        ips=["11.1.0.1","11.1.0.2","11.1.32.1","12.1.0.1"]
        outcomes={ips[0]:(42038,"8.8.8.8",True),ips[3]:(12389,"1.1.1.1",False),
                  ips[2]:(42038,"8.8.4.4",False),ips[1]:(35807,"9.9.9.9",False)}
        b, attempted, _=self.run_batch(list(map(server,ips)),outcomes)
        self.assertEqual(attempted,[ips[0],ips[3],ips[2],ips[1]])
        self.assertEqual((b.degraded_skips,b.failed,b.healthy),(1,1,2))

    def test_caps_and_exhaustion(self):
        ips=[f"11.{i}.0.1" for i in range(16)]
        b, attempted, _=self.run_batch(list(map(server,ips)),dict.fromkeys(ips))
        self.assertEqual((len(attempted),b.failed,b.stop_reason),(6,6,"real_attempt_cap"))
        outcomes={ip:(12389,"1.1.1.1",False) for ip in ips}
        b, attempted, _=self.run_batch(list(map(server,ips)),outcomes)
        self.assertEqual((len(attempted),b.used_skips,b.healthy,b.stop_reason),
                         (1+SKIP_CAP,SKIP_CAP,1,"asn_skip_cap"))
        self.assertEqual(finish_evidence_code(2,{},2,1),2)
        b, _, _=self.run_batch([server(ips[0])],outcomes)
        self.assertEqual((b.healthy,b.stop_reason),(1,"candidate_pool_exhausted"))
        b=AttemptBudget(ExitAdmission(),6,2,clock=lambda:360)
        self.assertEqual(list(b.order([server(ips[0])],360)),[])
        self.assertEqual(b.stop_reason,"wall_clock_exhausted")

    def test_origin_rotation_deterministic_and_diverse(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from weekly_vpn_budget import load_asn_hints
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"bgp.txt"
            path.write_text("11.0.0.0/8 # AS12389\n12.0.0.0/8 # AS12714\n13.0.0.0/8 # AS35807\n")
            hints=load_asn_hints(path)
        ips=[f"{a}.{b}.0.1" for a in (11,12,13) for b in range(1,7)]
        def order(day,batch,values):
            pool,_=select_pool(list(map(server,values)),2,max_attempts=6,cycle_date=day,batch_index=batch,asn_hints=hints)
            return [(s["server_ip"],s["_origin_asn_hint"]) for s in pool]
        first=set()
        for day in ("2026-12-10","2026-12-11"):
            for batch in range(8):
                a=order(day,batch,ips)
                self.assertEqual(a,order(day,batch,ips[::-1]))
                self.assertEqual(len({x[1] for x in a[:3]}),3)
                first.add(a[0][1])
        self.assertGreater(len(first),1)

    def test_changed_pinned_layout_fails_closed(self):
        for fn in (inject_budget,inject_discovery):
            with self.assertRaisesRegex(ValueError,"layout changed"):
                fn("def run(): pass")
