import unittest
from contextlib import contextmanager
from weekly_vpn_admission import ExitAdmission
from weekly_vpn_budget import (AttemptBudget, SKIP_CAP, select_pool, inject_budget,
                               inject_discovery, discover_combined, sanitize_openvpn, sanitize_openvpn_file)
from weekly_vpn_utls import finish_evidence_code


def server(ip, name=None):
    return {"server_ip": ip, "hostname": name or ip, "score": 0}


def info(asn, ip):
    return dict(asn=asn, ip=ip, country="RU", asn_conflict=False, verified_by_sources=2)


class BudgetTest(unittest.TestCase):
    def hints_path(self, contents):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path=Path(tmp.name)/"bgp.txt"
        path.write_text(contents)
        return path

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
        self.assertEqual((b.failed,b.charged,b.used_skips,b.degraded_skips,b.healthy),(2,3,3,0,2))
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
        self.assertEqual((len(attempted),b.failed,b.stop_reason),(8,8,"pre_admission_fail_cap"))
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

    def test_pre_admission_failures_leave_real_attempts_available(self):
        ips=[f"11.{i}.0.1" for i in range(16)]
        outcomes=dict.fromkeys(ips)
        outcomes.update({ips[5]:(12389,"1.1.1.1",False),ips[6]:(35807,"9.9.9.9",False)})
        budget, attempted, admission=self.run_batch(list(map(server,ips)),outcomes,limit=6,required=2)
        self.assertEqual(attempted,ips[:7])
        self.assertEqual((budget.stop_reason,budget.healthy,budget.charged),("complete",2,2))
        self.assertEqual(admission.asns,{12389,35807})
        self.assertEqual(budget.summary()["pre_admission_fails"],5)
        self.assertEqual(budget.summary()["pre_admission_fail_cap"],8)

    def test_pre_admission_failure_cap_stops_with_candidates_remaining(self):
        ips=[f"11.{i}.0.1" for i in range(16)]
        outcomes=dict.fromkeys(ips)
        outcomes[ips[8]]=(12389,"1.1.1.1",False)
        budget, attempted, _=self.run_batch(list(map(server,ips)),outcomes,limit=6,required=2)
        self.assertEqual(attempted,ips[:8])
        self.assertEqual((budget.stop_reason,budget.failed,budget.charged),("pre_admission_fail_cap",8,0))

    def test_origin_rotation_deterministic_and_diverse(self):
        hints=self.hints_path("11.0.0.0/8 # AS12389\n12.0.0.0/8 # AS12714\n13.0.0.0/8 # AS35807\n")
        ips=[f"{a}.{b}.0.1" for a in (11,12,13) for b in range(1,7)]
        def order(day,batch,values):
            pool,_=select_pool(list(map(server,values)),2,max_attempts=6,cycle_date=day,batch_index=batch,hints_path=hints)
            return [(s["server_ip"],s["_origin_asn_hint"]) for s in pool]
        first=set()
        for day in ("2026-12-10","2026-12-11"):
            for batch in range(8):
                a=order(day,batch,ips)
                self.assertEqual(a,order(day,batch,ips[::-1]))
                self.assertEqual(len({x[1] for x in a[:3]}),3)
                first.add(a[0][1])
        self.assertGreater(len(first),1)


    def test_incident_49232063334_score_and_degraded_asn(self):
        # High-scoring AS12389 across many /16s must not crowd out other origins.
        bad = [server(f"11.{i}.0.1") for i in range(1, 19)]
        for candidate in bad:
            candidate["score"] = 1000
        good = [server("12.1.0.1"), server("13.1.0.1")]
        hints = self.hints_path("11.0.0.0/8 # AS12389\n12.0.0.0/8 # AS12714\n13.0.0.0/8 # AS35807\n")
        pool, meta = select_pool(bad + good, 2, max_attempts=6,
                                 cycle_date="2026-12-14", hints_path=hints)
        self.assertEqual({s["_origin_asn_hint"] for s in pool[:3]}, {12389,12714,35807})
        self.assertEqual(len(pool), 16)
        self.assertEqual(meta["selected_distinct_asns"], 0)
        self.assertEqual(meta["selected_asns"], [])
        outcomes = {s["server_ip"]: (12389,"8.8.8.8",True) for s in bad}
        outcomes.update({"12.1.0.1": (12714,"1.1.1.1",False),
                         "13.1.0.1": (35807,"9.9.9.9",False)})
        b, attempted, admission = self.run_batch(pool, outcomes)
        self.assertEqual(len(attempted), 3)
        self.assertEqual(admission.asns, {12714,35807})
        self.assertEqual(admission.degraded, {12389})
        self.assertEqual((b.charged,b.failed,b.degraded_skips,b.healthy),(3,1,0,2))
        self.assertEqual(b.stop_reason,"complete")

    def test_pr_pilot_49239790754_catalog_starvation(self):
        # The failed pilot had no cycle_key and all six attempts were
        # high-score API nodes, despite usable VPNObratno profiles.
        api = [server(f"11.{i}.0.1") for i in range(1, 7)]
        for row in api:
            row.update(score=9999, source="VPN_GATE")
        obratno = [server("12.1.0.1"), server("13.1.0.1")]
        for row in obratno:
            row["source"] = "VPNOBRATNO"
        hints = self.hints_path("11.0.0.0/8 # AS12389\n12.0.0.0/8 # AS12714\n13.0.0.0/8 # AS35807\n")
        pool, meta = select_pool(api + obratno, 2, max_attempts=6,
                                 cycle_date=None, hints_path=hints)
        self.assertEqual(meta["origin_asn_hint_candidates"], 8)
        self.assertEqual(meta["origin_asn_hints"], [12389, 12714, 35807])
        self.assertEqual(meta["selected_distinct_asns"], 0)
        self.assertEqual({s["_origin_asn_hint"] for s in pool[:3]}, {12389,12714,35807})
        outcomes = {row["server_ip"]: None for row in api}
        outcomes.update({"12.1.0.1": (12714,"1.1.1.1",False),
                         "13.1.0.1": (35807,"9.9.9.9",False)})
        budget, attempted, admission = self.run_batch(pool, outcomes)
        self.assertEqual(admission.asns, {12714,35807})
        self.assertEqual((budget.charged,budget.failed,budget.healthy),(2,1,2))
        self.assertEqual(budget.summary()["catalog_attempts"], {"VPNOBRATNO":2,"VPN_GATE":1})
        self.assertEqual(budget.stop_reason,"complete")

    def test_no_hint_catalog_failure_does_not_consume_six_attempts(self):
        api = [dict(server(f"11.{i}.0.1"), score=9999) for i in range(1,7)]
        other = [dict(server("12.1.0.1"), source="VPNOBRATNO"),
                 dict(server("13.1.0.1"), source="VPNOBRATNO")]
        pool, meta = select_pool(api + other, 2, max_attempts=6)
        self.assertEqual(meta["origin_asn_hint_candidates"],0)
        outcomes = {row["server_ip"]: None for row in api}
        outcomes.update({"12.1.0.1": (12714,"1.1.1.1",False),
                         "13.1.0.1": (35807,"9.9.9.9",False)})
        budget, _, _ = self.run_batch(pool, outcomes)
        self.assertEqual((budget.charged,budget.failed,budget.healthy),(2,1,2))
        self.assertEqual(budget.summary()["catalog_pre_admission_failures"], {"VPN_GATE":1})

    def test_catalog_fallback_and_canonical_deduplication(self):
        a = server("11.1.0.1","vpn123.opengw.net")
        b = server("12.1.0.1","vpn456")
        c = server("13.1.0.1","VPN123.")
        d = server("11.1.0.1","vpn789")
        def first():
            return [a], {}
        def second():
            return [b,c,d], {}
        def unavailable():
            raise TimeoutError("catalog unavailable")
        rows, meta = discover_combined((("vpnobratno",first),("vpngate",second)))
        self.assertEqual(rows,[a,b])
        self.assertEqual(meta["usable_profiles"],2)
        for name, other in (("vpnobratno","vpngate"),("vpngate","vpnobratno")):
            rows, meta = discover_combined(((name,unavailable),(other,first)))
            self.assertEqual(rows,[a])
            self.assertEqual(meta["catalogs"][name]["status"],"unavailable")
        rows, meta = discover_combined((("vpnobratno",unavailable),("vpngate",unavailable)))
        self.assertEqual(rows,[])
        self.assertEqual(meta["usable_profiles"],0)

    def test_unknown_hint_never_skips_without_verified_exit(self):
        a, b, c = [server(f"11.{i}.0.1") for i in range(1,4)]
        for candidate in (a,b,c):
            candidate["_origin_asn_hint"] = 12389
        budget, attempted, admission = self.run_batch([a,b,c],{
            a["server_ip"]:(12389,"8.8.8.8",True),
            b["server_ip"]:(12714,"1.1.1.1",False),
            c["server_ip"]:(35807,"9.9.9.9",False)})
        self.assertEqual(len(attempted),3)
        self.assertEqual(budget.charged,3)
        self.assertEqual(budget.degraded_skips,0)
        self.assertEqual(admission.asns,{12714,35807})

    def test_openvpn_diagnostics_only_fixed_categories(self):
        self.assertEqual(sanitize_openvpn(b"secret host key\nAUTH_FAILED\nTLS Error: private data"),
                         ["AUTH_REJECTED","TLS_ERROR"])
        self.assertEqual(sanitize_openvpn(b"AUTH_FAILED"+b"x"*65536),[])
        from tempfile import TemporaryDirectory
        from pathlib import Path
        with TemporaryDirectory() as directory:
            path = Path(directory) / "openvpn.log"
            path.write_bytes(b"AUTH_FAILED" + b"x"*65536 + b"SIGTERM")
            self.assertEqual(sanitize_openvpn_file(path), ["TERMINATED"])

    def test_changed_pinned_layout_fails_closed(self):
        for fn in (inject_budget,inject_discovery):
            with self.assertRaisesRegex(ValueError,"layout changed"):
                fn("def run(): pass")
