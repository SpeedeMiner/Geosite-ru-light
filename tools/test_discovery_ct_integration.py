import unittest
from discover_corporate_domains import CTUnavailable, daily_seeds, discover, schedule_ct

def fixture_scheduler(query, calls=None):
    def schedule(seeds, *args):
        fixtures = {}
        for seed in seeds:
            try:
                fixtures[seed] = {"rows": query(seed)}
            except CTUnavailable as exc:
                fixtures[seed] = {"error": str(exc)}
        result = schedule_ct(seeds, *args, fixtures=fixtures)
        if calls is not None:
            calls.extend(result["attempted"])
        return result
    return schedule

class CTTest(unittest.TestCase):

    def test_only_verified_seed_and_bounded(self):
        calls=[]
        def probe(host,timeout):
            if host=="failed.example.net": raise OSError("offline")
            return [host],{},b""
        def ct(seed):
            return [{"name_value":seed+"\napi.example.net\nwww.habr.com\nx.ru"}]
        rows,errors,success,total=discover([("X","seed.example.com"),("Y","failed.example.net")],
                 [],{},1,10,0,probe=probe,ct_scheduler=fixture_scheduler(ct, calls),max_ct=6)
        self.assertEqual(calls,["seed.example.com"])
        self.assertEqual(next(r for r in rows if r["domain"]=="api.example.net")["signals"],"CT_SAN")
        self.assertFalse(any(r["domain"] in ("www.habr.com","x.ru") for r in rows))

    def test_http_errors_and_timeouts_retain_verified_san(self):
        def probe(host,timeout):
            return [host,"san.example.net"],{},b""
        for failure in ("HTTP 429", "HTTP 502", "HTTP 503", "CT request timeout", "CT network failure", "response too large", "invalid CT response"):
            with self.subTest(failure=failure):
                def fail(seed):
                    raise CTUnavailable(failure)
                rows,errors,success,total=discover([("X","seed.example.com")],[],{},1,10,0,
                    probe=probe,ct_scheduler=fixture_scheduler(fail),max_ct=6)
                self.assertEqual(success,1)
                self.assertIn("san.example.net",{r["domain"] for r in rows})
                self.assertEqual(errors,[{"seed":"seed.example.com","error":"CT: "+failure}])

    def test_daily_shards_and_budget(self):
        from datetime import date,timedelta
        seeds=[f"s{i}.example.net" for i in range(27)]
        day=date(2026,12,7)
        shards=[daily_seeds(seeds,day+timedelta(days=i)) for i in range(7)]
        self.assertEqual(set.union(*shards),set(seeds))
        self.assertEqual(sum(map(len,shards)),len(seeds))
        self.assertLessEqual(max(map(len,shards)),4)
        self.assertEqual(shards[0],daily_seeds(list(reversed(seeds)),day+timedelta(days=7)))
        calls=[]
        def probe(host,timeout):return [host,"san.example.org"],{},b""
        def ct(seed):return []
        rows,errors,*_=discover([("X",s) for s in seeds],[],{},1,20,0,probe=probe,
            ct_scheduler=fixture_scheduler(ct, calls),max_ct=6,ct_day=day,ct_budget=0)
        self.assertFalse(calls)
        self.assertTrue(any(e["error"]=="CT: budget exhausted" for e in errors))
        self.assertIn("san.example.org",{r["domain"] for r in rows})

    def test_compact_seed_rotation_and_excluded_candidates(self):
        calls = []
        def ct(seed):
            return [{"name_value": seed+"\napi.example.net\napi.ru\nstream.kick.com"}]
        rows, errors, successes, _ = discover([("X", "seed.ru"), ("Y", "habr.com"), ("Z", "4pda.to")],
            [], {}, 1, 10, 0, probe=lambda h,t: ([h],{},b""), ct_scheduler=fixture_scheduler(ct, calls), max_ct=6)
        self.assertEqual(calls, ["seed.ru"])
        self.assertEqual([r["domain"] for r in rows], ["api.example.net"])
        self.assertEqual(successes, 1)


    def test_ct_error_degrades_collection(self):
        from discover_corporate_domains import collection_status
        from discover_corporate_domains import CTUnavailable
        def fail(seed):
            raise CTUnavailable("HTTP 429")
        _, errors, successes, _ = discover([("X","seed.ru")],[],{},1,10,0,
            probe=lambda h,t: ([h],{},b""),ct_scheduler=fixture_scheduler(fail),max_ct=6)
        self.assertEqual(collection_status(successes, 1, errors), "partial")


class IncrementalCTTests(unittest.TestCase):


    def test_breaker_does_not_starve_shard_tail(self):
        from discover_corporate_domains import CTUnavailable
        from discover_corporate_domains import discover
        seeds = [("A", f"s{i}.ru") for i in range(6)]
        state = {"ct_cursors": {host: {"entry_id": 10} for _, host in seeds}}
        calls = []
        def fail(host):
            raise CTUnavailable("HTTP 503")
        for _ in range(2):
            discover(seeds, [], {}, 1, 20, 0,
                     probe=lambda host, timeout: ([host], {}, b""),
                     ct_scheduler=fixture_scheduler(fail, calls), max_ct=6, discovery_state=state, ct_budget=100)
        self.assertEqual(calls, [host for _, host in seeds])
        self.assertEqual({v["entry_id"] for v in state["ct_cursors"].values()}, {10})

    def test_incremental_page_survives_candidate_ranking(self):
        from discover_corporate_domains import discover
        state = {}
        def ct(host):
            return [{"id":11, "not_before":"2026-12-02T00:00:00",
                     "name_value":host+"\nct1.example.net\nct2.example.net\nct3.example.net"}]
        def probe(host, timeout):
            return [host, "live1.example.net", "live2.example.net"], {}, b""
        first, _, _, _ = discover([("A","seed.ru")], [], {}, 1, 3, 1,
            probe=probe, resolver=lambda _: [], inventory=["inventory.example.net"],
            max_inventory_dns=1, ct_scheduler=fixture_scheduler(ct), max_ct=1, discovery_state=state)
        self.assertEqual({r["domain"] for r in first if "CT_SAN" in r["signals"]},
                         {"ct1.example.net","ct2.example.net"})
        self.assertEqual(state["ct_cursors"]["seed.ru"].get("entry_id",0),0)
        second, _, _, _ = discover([("A","seed.ru")], [], {}, 1, 3, 1,
            probe=probe, resolver=lambda _: [], inventory=["inventory.example.net"],
            max_inventory_dns=1, ct_scheduler=fixture_scheduler(ct), max_ct=1, discovery_state=state)
        self.assertIn("ct3.example.net", {r["domain"] for r in second})
        self.assertEqual(state["ct_cursors"]["seed.ru"]["entry_id"],11)

    def test_breaker_and_fallback_leave_failed_seed_cursors(self):
        from discover_corporate_domains import CTUnavailable
        from discover_corporate_domains import discover
        seeds = [("A", f"s{i}.ru") for i in range(6)]
        calls = []
        cursors = {"ct_cursors": {host: {"entry_id": 10} for _, host in seeds}}
        def fail(host):
            raise CTUnavailable("HTTP 429")
        rows, errors, *_ = discover(seeds, [], {}, 1, 20, 0,
             probe=lambda host, timeout: ([host, "san.example.net"], {}, b""),
             ct_scheduler=fixture_scheduler(fail, calls), max_ct=6, discovery_state=cursors, ct_budget=100)
        self.assertEqual(len(calls), 3)
        self.assertEqual(sum("circuit open" in x["error"] for x in errors), 3)
        self.assertEqual({v["entry_id"] for v in cursors["ct_cursors"].values()}, {10})
        self.assertEqual(rows[0]["signals"], "TLS_SAN")
