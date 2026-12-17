import unittest
from corporate_ct import parse_ct
from discover_corporate_domains import normalize_domain,is_target,discover

class CTTest(unittest.TestCase):
    def test_exact_seed_and_wildcards(self):
        rows=[{"name_value":"seed.example.com\napi.example.net\n*.wild.example.net\nbad.local"},
              {"name_value":"unrelated.example.com\nother.example.net"},
              {"name_value":"*.seed.example.com\nnot-proven.example.net"}]
        self.assertEqual(parse_ct(rows,"seed.example.com",normalize_domain),["api.example.net","bad.local"])
        self.assertFalse(is_target("bad.local"))
        self.assertFalse(is_target("test.moscow"))
        self.assertFalse(is_target("forum.4pda.to"))
    def test_only_verified_seed_and_bounded(self):
        calls=[]
        def probe(host,timeout):
            if host=="failed.example.net": raise OSError("offline")
            return [host],{},b""
        def ct(seed):
            calls.append(seed)
            return [{"name_value":seed+"\napi.example.net\nwww.habr.com\nx.ru"}]
        rows,errors,success,total=discover([("X","seed.example.com"),("Y","failed.example.net")],
                 [],{},1,10,0,probe=probe,ct_query=ct,max_ct=6)
        self.assertEqual(calls,["seed.example.com"])
        self.assertEqual(next(r for r in rows if r["domain"]=="api.example.net")["signals"],"CT_SAN")
        self.assertFalse(any(r["domain"] in ("www.habr.com","x.ru") for r in rows))

    def test_http_errors_and_timeouts_retain_verified_san(self):
        import subprocess
        from unittest.mock import patch
        from corporate_ct import query_ct, CTUnavailable
        def probe(host,timeout):
            return [host,"san.example.net"],{},b""
        for failure in (429,502,503,"timeout","network"):
            with self.subTest(failure=failure):
                from corporate_ct import _native
                def call(operation, **request):
                    if operation != "query":
                        return _native(operation, **request)
                    if failure == "timeout":
                        raise subprocess.TimeoutExpired("corporate-ct", 10)
                    if failure == "network":
                        raise CTUnavailable("CT network failure")
                    raise CTUnavailable("HTTP " + str(failure))
                with patch("corporate_ct._native", side_effect=call):
                    rows,errors,success,total=discover([("X","seed.example.com")],[],{},1,10,0,
                                                      probe=probe,ct_query=query_ct,max_ct=6)
                self.assertEqual(success,1)
                self.assertIn("san.example.net",{r["domain"] for r in rows})
                self.assertEqual(len(errors),1)
                self.assertTrue(errors[0]["error"].startswith("CT: "))
                if isinstance(failure,int):
                    self.assertIn(str(failure),errors[0]["error"])

    def test_daily_shards_and_budget(self):
        from corporate_ct import daily_seeds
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
        def ct(seed):calls.append(seed);return []
        rows,errors,*_=discover([("X",s) for s in seeds],[],{},1,20,0,probe=probe,
            ct_query=ct,max_ct=6,ct_day=day,ct_budget=0)
        self.assertFalse(calls)
        self.assertTrue(any(e["error"]=="CT: budget exhausted" for e in errors))
        self.assertIn("san.example.org",{r["domain"] for r in rows})

    def test_compact_seed_rotation_and_excluded_candidates(self):
        calls = []
        def ct(seed):
            calls.append(seed)
            return [{"name_value": seed+"\napi.example.net\napi.ru\nstream.kick.com"}]
        rows, errors, successes, _ = discover([("X", "seed.ru"), ("Y", "habr.com"), ("Z", "4pda.to")],
            [], {}, 1, 10, 0, probe=lambda h,t: ([h],{},b""), ct_query=ct, max_ct=6)
        self.assertEqual(calls, ["seed.ru"])
        self.assertEqual([r["domain"] for r in rows], ["api.example.net"])
        self.assertEqual(successes, 1)

    def test_multitenant_psl_and_wildcards(self):
        seed = "seed.example.co.uk"
        same = [f"s{i}.example.co.uk" for i in range(60)]
        self.assertIn(same[0], parse_ct([{"name_value":"\n".join([seed]+same)}],seed,normalize_domain))
        distinct = [f"*.tenant{i}.co.uk" for i in range(50)]
        self.assertEqual(parse_ct([{"name_value":"\n".join([seed,"candidate.example.net"]+distinct)}],seed,normalize_domain), [])
        self.assertIn("candidate.example.net", parse_ct([{"name_value":"\n".join([seed,"candidate.example.net"]+distinct[:48])}],seed,normalize_domain))

    def test_ct_error_degrades_collection(self):
        from discover_corporate_domains import collection_status
        from corporate_ct import CTUnavailable
        def fail(seed):
            raise CTUnavailable("HTTP 429")
        _, errors, successes, _ = discover([("X","seed.ru")],[],{},1,10,0,
            probe=lambda h,t: ([h],{},b""),ct_query=fail,max_ct=6)
        self.assertEqual(collection_status(successes, 1, errors), "partial")


class IncrementalCTTests(unittest.TestCase):
    def test_partial_failure_retains_cursor(self):
        from corporate_ct import incremental_ct, CTUnavailable
        from discover_corporate_domains import normalize_domain
        previous = {"entry_id": 10, "not_before": "2026-12-01T00:00:00"}
        row = {"id": 11, "not_before": "2026-12-02T00:00:00",
               "name_value": "seed.ru\napi.example.net"}
        with self.assertRaises(CTUnavailable):
            incremental_ct([row, {"id": 12}], "seed.ru", normalize_domain, previous)
        self.assertEqual(previous["entry_id"], 10)
        names, next_cursor = incremental_ct([row], "seed.ru", normalize_domain, previous)
        self.assertEqual(names, ["api.example.net"])
        self.assertEqual(next_cursor["entry_id"], 11)
        self.assertEqual(incremental_ct([row], "seed.ru", normalize_domain, next_cursor),
                         ([], next_cursor))

    def test_bounded_pages_resume_inside_one_certificate(self):
        from corporate_ct import incremental_ct
        from discover_corporate_domains import normalize_domain
        hosts = [f"s{i:03d}.example.net" for i in range(125)]
        row = {"id": 11, "not_before": "2026-12-02T00:00:00",
               "name_value": "\n".join(["seed.ru"] + hosts)}
        first, cursor = incremental_ct([row], "seed.ru", normalize_domain)
        self.assertEqual(len(first), 100)
        self.assertEqual(cursor.get("entry_id", 0), 0)
        self.assertEqual(cursor["pending_id"], 11)
        second, cursor = incremental_ct([row], "seed.ru", normalize_domain, cursor)
        self.assertEqual(len(second), 25)
        self.assertEqual(set(first+second), set(hosts))
        self.assertEqual(cursor["entry_id"], 11)
        self.assertNotIn("pending_id", cursor)

    def test_breaker_does_not_starve_shard_tail(self):
        from corporate_ct import CTUnavailable
        from discover_corporate_domains import discover
        seeds = [("A", f"s{i}.ru") for i in range(6)]
        state = {"ct_cursors": {host: {"entry_id": 10} for _, host in seeds}}
        calls = []
        def fail(host):
            calls.append(host)
            raise CTUnavailable("HTTP 503")
        for _ in range(2):
            discover(seeds, [], {}, 1, 20, 0,
                     probe=lambda host, timeout: ([host], {}, b""),
                     ct_query=fail, max_ct=6, discovery_state=state, ct_budget=100)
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
            max_inventory_dns=1, ct_query=ct, max_ct=1, discovery_state=state)
        self.assertEqual({r["domain"] for r in first if "CT_SAN" in r["signals"]},
                         {"ct1.example.net","ct2.example.net"})
        self.assertEqual(state["ct_cursors"]["seed.ru"].get("entry_id",0),0)
        second, _, _, _ = discover([("A","seed.ru")], [], {}, 1, 3, 1,
            probe=probe, resolver=lambda _: [], inventory=["inventory.example.net"],
            max_inventory_dns=1, ct_query=ct, max_ct=1, discovery_state=state)
        self.assertIn("ct3.example.net", {r["domain"] for r in second})
        self.assertEqual(state["ct_cursors"]["seed.ru"]["entry_id"],11)

    def test_breaker_and_fallback_leave_failed_seed_cursors(self):
        from corporate_ct import CTUnavailable
        from discover_corporate_domains import discover
        seeds = [("A", f"s{i}.ru") for i in range(6)]
        calls = []
        cursors = {"ct_cursors": {host: {"entry_id": 10} for _, host in seeds}}
        def fail(host):
            calls.append(host)
            raise CTUnavailable("HTTP 429")
        rows, errors, *_ = discover(seeds, [], {}, 1, 20, 0,
             probe=lambda host, timeout: ([host, "san.example.net"], {}, b""),
             ct_query=fail, max_ct=6, discovery_state=cursors, ct_budget=100)
        self.assertEqual(len(calls), 3)
        self.assertEqual(sum("circuit open" in x["error"] for x in errors), 3)
        self.assertEqual({v["entry_id"] for v in cursors["ct_cursors"].values()}, {10})
        self.assertEqual(rows[0]["signals"], "TLS_SAN")
