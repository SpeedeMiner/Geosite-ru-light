import unittest
from augment_weekly_vpn_plan import augment

class ResearchQueueTest(unittest.TestCase):
    def test_queue_filter_and_revisit(self):
        manifest={"targets":[]}
        categories={"RU":{"domain_suffix":["ru"]},"BLOCK":{"domain":["blocked.example.com"]},"GITHUB":{"domain_suffix":["github.com"]}}
        new={h:{"reasons":["corporate_san_or_seed"]} for h in ["ok.example.net","a.ru","blocked.example.com","api.github.com","forum.4pda.to","held.example.net"]}
        s={"domains":{}}
        out=augment(manifest,categories,{"held.example.net":"hold"},{"4pda.to"},s,new)
        self.assertEqual([r["host"] for r in out["targets"]],["ok.example.net"])
        self.assertEqual(out["targets"][0]["type"],"full")
        again=augment(manifest,categories,{},{"4pda.to"},{"domains":{},"research_queue":out["research_queue"]},{})
        self.assertEqual(again["targets"],out["targets"])

    def test_daily_cap_keeps_rotation_and_revisits(self):
        def row(h,cohort):
            return dict(host=h,cohort=cohort,type="full",rule=h,url="https://"+h+"/",markers="",source="test")
        old=[row(f"archive{i}.example.net","weekly_unknown") for i in range(37)]
        candidates=[row(f"hold{i:03}.example.net","weekly_hold") for i in range(100)]
        manifest={"cycle_key":"2026-12-08","targets":old+candidates[:40],"base_candidates":candidates}
        domains={candidates[-1]["host"]:{"cycle_key":"2026-12-07","consecutive_success_cycles":1}}
        new={f"corp{i}.example.net":{"reasons":["corporate_san_or_seed"]} for i in range(60)}
        out=augment(manifest,{"RU":{"domain_suffix":["ru"]}}, {},set(),{"domains":domains},new)
        self.assertEqual(len(out["targets"]),77)
        self.assertEqual(out["batch_count"],4)
        self.assertEqual(len(out["deferred_candidates"]),120)
        self.assertEqual(sum(r["cohort"]=="weekly_unknown" for r in out["targets"]),37)
        self.assertIn(candidates[-1]["host"],{r["host"] for r in out["targets"]})
        self.assertEqual(len(out["research_queue"]),60)

    def test_same_day_lock_and_off_rotation_archive(self):
        def row(h):
            return dict(host=h,cohort="weekly_hold",type="domain",rule=h)
        candidates=[f"h{i:02}.example.net" for i in range(80)]
        manifest={"cycle_key":"2026-12-08","targets":[row(h) for h in candidates[:40]],"base_candidates":[row(h) for h in candidates],
                  "archive_hosts":["archive.example.net"]}
        cats={"RU":{"domain_suffix":["ru"]}}
        first=augment(manifest,cats,{},set(),{"domains":{}},{})
        names=[r["host"] for r in first["targets"]]
        state={"domains":{h:{"cycle_key":"2026-12-08"} for h in names},
               "daily_plan":{"cycle_key":"2026-12-08","candidates":names}}
        new={h:{"reasons":["corporate_san_or_seed"]} for h in ("archive.example.net","new.example.net")}
        second=augment(manifest,cats,{},set(),state,new)
        self.assertEqual([r["host"] for r in second["targets"]],names)
        self.assertNotIn("archive.example.net",second["research_queue"])
        self.assertIn("new.example.net",second["deferred_candidates"])
        tomorrow=augment(dict(manifest,cycle_key="2026-12-09"),cats,{},set(),state,new)
        self.assertNotEqual([r["host"] for r in tomorrow["targets"]],names)

    def test_retired_research_backlog_removed(self):
        from augment_weekly_vpn_plan import excluded_names
        names = excluded_names()
        self.assertIn("icq.com", names)
        self.assertIn("xn--d1abkf4ap.fun", names)
        old = {"reasons":["ru_asn_ip"]}
        out = augment({"targets":[]},{"RU":{"domain_suffix":["ru"]}}, {}, names,
            {"domains":{},"research_queue":{"ads.icq.com":old,"ciciq.net":old,"keep.example.net":old}},
            {"sub.showmyip.biz":old})
        self.assertEqual(set(out["research_queue"]), {"keep.example.net"})
        self.assertEqual([r["host"] for r in out["targets"]], ["keep.example.net"])

    def test_merge_and_purge_legacy_empty_reasons(self):
        old = {"reasons":["corporate_san_or_seed"],"first_seen_at":"2026-12-01",
               "last_seen_at":"2026-12-02","signals":["TLS_SAN"],"evidence":"original"}
        new = {"reasons":["ru_asn_ip"],"first_seen_at":"2026-12-09",
               "last_seen_at":"2026-12-09","signals":["CSP"],"evidence":"new"}
        out = augment({"targets":[]},{"RU":{"domain_suffix":["ru"]}}, {}, set(),
            {"domains":{},"research_queue":{"ok.example.net":old,"tracker.example.net":{"reasons":[]}}},
            {"ok.example.net":new})
        self.assertNotIn("tracker.example.net",out["research_queue"])
        m=out["research_queue"]["ok.example.net"]
        self.assertEqual(m["reasons"],["corporate_san_or_seed","ru_asn_ip"])
        self.assertEqual(m["first_seen_at"],"2026-12-01")
        self.assertEqual(m["last_seen_at"],"2026-12-09")
        self.assertIn("original",m["evidence"])
