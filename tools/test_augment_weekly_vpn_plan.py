import unittest
from augment_weekly_vpn_plan import augment, excluded_names, forbidden
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]

class MissingCoreInventoryTest(unittest.TestCase):
    def test_main_keeps_corporate_san_without_core_inventory(self):
        import contextlib
        import csv
        import io
        import json
        import os
        import sys
        import tempfile
        from unittest.mock import patch
        import augment_weekly_vpn_plan as plan

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "base"
            base.mkdir()
            corporate = root / "corporate"
            corporate.mkdir()
            queue = corporate / "geosite_RU_discovery_review_queue.tsv"
            fields = ["domain", "review_priority", "other_dat_categories", "signals", "seeds", "evidence",
                      "matched_core_asns", "dns_checked", "review_decision", "auto_direct"]
            with queue.open("w", newline="", encoding="utf-8") as stream:
                writer = csv.DictWriter(stream, fieldnames=fields, delimiter="\t")
                writer.writeheader()
                writer.writerow(dict(domain="api.fixture.example.net", review_priority="PRIORITY_MANUAL_REVIEW",
                    other_dat_categories="", signals="TLS_SAN", seeds="yandex.ru (Yandex)", evidence="TLS SAN",
                    matched_core_asns="AS100", dns_checked="yes", review_decision="UNREVIEWED", auto_direct="NO"))
            (base / "manifest.json").write_text(json.dumps(dict(source_run="1", source_sha="abc",
                source_attempt="1", event="workflow_dispatch")), encoding="utf-8")
            env = dict(GITHUB_RUN_ID="1", GITHUB_SHA="abc", GITHUB_RUN_ATTEMPT="1",
                       GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_OUTPUT=str(root / "output"))
            def capture_augment(manifest, categories, reviews, excluded, state, new, **kwargs):
                self.assertEqual(new["api.fixture.example.net"]["reasons"], ["corporate_san_or_seed"])
                return dict(targets=[], research_queue=new)
            output = io.StringIO()
            with patch.dict(os.environ, env), patch.object(sys, "argv", ["plan", str(base), "dat", str(root / "out"),
                    "--corporate", str(corporate)]), \
                 patch.object(plan, "parse_dat", return_value={"RU": {}}), \
                 patch.object(plan, "read_reviews", return_value={}, create=True), \
                 patch.object(plan, "excluded_names", return_value=set()), \
                 patch.object(plan, "manual_full", return_value=False), \
                 patch.object(plan, "weekly_report", return_value=False), \
                 patch.object(plan, "traffic_candidates", return_value={}), \
                 patch.object(plan, "augment", side_effect=capture_augment), \
                 patch("locked_geosite_inputs.native", wraps=__import__("locked_geosite_inputs").native) as native, \
                 contextlib.redirect_stdout(output):
                # Avoid writing a plan artifact while exercising the real native intake.
                original = native._mock_wraps
                native.side_effect = lambda command, *args, **kwargs: (
                    b"" if command == "vpn-effective-plan" else original(command, *args, **kwargs))
                plan.main()
            self.assertIn("missing_CORE_inventory", output.getvalue())

def measured(day, *, reasons=(), status='active', verdict='ALIVE_RU'):
    return dict(cycle_key=day,last_checked_at=day+'T10:00:00Z',last_asns=['1','2'],
                last_run_id='123',last_status=verdict,quarantine_status=status,
                consecutive_success_cycles=1,success_receipts=[dict(cycle_key=day,run_id='123',reasons=list(reasons))])

def target(h,cohort='weekly_hold',kind='full',**extra):
    return dict(host=h,cohort=cohort,type=kind,rule=h,url='https://'+h+'/',markers='',source='test',**extra)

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

    def test_run_bound_keeps_rotation_and_revisits(self):
        def row(h,cohort):
            return dict(host=h,cohort=cohort,type="full",rule=h,url="https://"+h+"/",markers="",source="test")
        old=[row(f"archive{i}.example.net","weekly_unknown") for i in range(37)]
        candidates=[row(f"hold{i:03}.example.net","weekly_hold") for i in range(100)]
        manifest={"cycle_key":"2026-12-08","targets":old+candidates[:40],"base_candidates":candidates}
        domains={candidates[-1]["host"]:measured("2026-12-07",reasons=["ru_asn_ip"])}
        new={f"corp{i}.example.net":{"reasons":["corporate_san_or_seed"]} for i in range(60)}
        out=augment(manifest,{"RU":{"domain_suffix":["ru"],"domain":[r["host"] for r in old]}}, {},set(),{"domains":domains},new)
        self.assertEqual(len(out["targets"]),160)
        self.assertEqual(out["batch_count"],8)
        self.assertEqual(len(out["deferred_candidates"]),37)
        self.assertEqual(sum(r["cohort"]=="weekly_unknown" for r in out["targets"]),37)
        self.assertIn(candidates[-1]["host"],{r["host"] for r in out["targets"]})
        self.assertEqual(len(out["research_queue"]),60)

    def test_same_day_new_work_and_off_rotation_archive(self):
        def row(h):
            return dict(host=h,cohort="weekly_hold",type="domain",rule=h)
        candidates=[f"h{i:02}.example.net" for i in range(80)]
        manifest={"cycle_key":"2026-12-08","targets":[row(h) for h in candidates[:40]],"base_candidates":[row(h) for h in candidates],
                  "archive_hosts":["archive.example.net"]}
        cats={"RU":{"domain_suffix":["ru"]}}
        first=augment(manifest,cats,{},set(),{"domains":{}},{})
        names=[r["host"] for r in first["targets"]]
        state={"domains":{h:measured("2026-12-08") for h in names},
               "daily_plan":{"cycle_key":"2026-12-08","candidates":names}}
        new={h:{"reasons":["corporate_san_or_seed"]} for h in ("archive.example.net","new.example.net")}
        second=augment(manifest,cats,{},set(),state,new)
        second_names={r["host"] for r in second["targets"]}
        self.assertIn("new.example.net",second_names)
        self.assertFalse(second_names & set(names))
        self.assertNotIn("archive.example.net",second["research_queue"])
        self.assertNotIn("archive.example.net",second_names)
        tomorrow=augment(dict(manifest,cycle_key="2026-12-09"),cats,{},set(),state,new)
        self.assertNotEqual([r["host"] for r in tomorrow["targets"]],names)

    def test_go_exclusion_parity(self):
        # Independent inventory from all quoted array rows, including U-labels.
        expected={"habr.com","4pda.to","stream.kick.com"}
        for filename in ("internal/ruunregistered/domains.go","internal/ruretired/icq.go","internal/ruretired/parked.go"):
            expected.update(re.findall(r'(?m)^\s*"([^"]+)",\s*$',(ROOT/filename).read_text(encoding="utf-8")))
        names=excluded_names(ROOT)
        self.assertEqual(names,expected)
        self.assertIn("gosuslugi.app",names)
        self.assertIn("аська-скачать.com",names)
        self.assertIn("xn----7sbaba0dc6cdn7cxcj.com",names)
        for h in expected:
            with self.subTest(host=h):
                self.assertTrue(forbidden(h,{"RU":{}},{},names))
                self.assertTrue(forbidden("www."+h,{"RU":{}},{},names))

    def test_level0_replay_all_cohorts_and_queue(self):
        day="2026-12-09"
        previous="2026-12-08"
        held={"2gis.io","kinopoisk.net","ok.games"}
        blocked={"cabinet-web-service.com","showmyip.biz","icq.com",
                 "same-day.example.net","no-reason.example.net","covered.example.net",
                 "excluded.example.net","gosuslugi.app"}|held
        rows=[target(h) for h in sorted(blocked)]
        rows += [target("delta.example.net","weekly_delta"),
                 target("diagnostic.example.net"),
                 target("geo.example.net"),
                 target("archive.example.net","weekly_unknown"),
                 target("archive-done.example.net","weekly_unknown"),
                 target("archive-excluded.example.net","weekly_unknown"),
                 target("archive-retired.example.net","weekly_unknown"),
                 target("archive-absent.example.net","weekly_unknown")]
        state={"domains":{
            "cabinet-web-service.com":measured(previous,status="promoted"),
            "same-day.example.net":measured(day),
            "no-reason.example.net":measured(previous),
            "excluded.example.net":measured(previous,status="excluded"),
            "gosuslugi.app":measured(previous,status="ready_for_unregistered_exclusion",verdict="UNREGISTERED"),
            "geo.example.net":measured(previous,reasons=["ru_asn_ip"]),
            "archive-done.example.net":measured(day),
            "archive-excluded.example.net":measured(previous,status="excluded"),
        }, "research_queue":{h:{"reasons":["corporate_san_or_seed"]} for h in blocked-{"same-day.example.net","no-reason.example.net"}}}
        cats={"RU":{"domain":["cabinet-web-service.com","archive.example.net","archive-done.example.net","archive-excluded.example.net","archive-retired.example.net"],
                    "domain_suffix":["example.org","covered.example.net"]}}
        exclusions=excluded_names(ROOT)|{"archive-retired.example.net"}
        reviews={h:"hold" for h in held}
        manifest={"cycle_key":day,"targets":[r for r in rows if r["cohort"]=="weekly_unknown"],
                  "base_candidates":[r for r in rows if r["cohort"]!="weekly_unknown"]}
        out=augment(manifest,cats,reviews,exclusions,state,{},fresh=True)
        names={r["host"] for r in out["targets"]}
        self.assertEqual(names,{"archive.example.net","diagnostic.example.net","delta.example.net","geo.example.net"})
        self.assertFalse(names & blocked)
        self.assertEqual(out["research_queue"],{})
        self.assertEqual(out["batch_count"],4)
        self.assertEqual(next(r for r in out["targets"] if r["host"]=="geo.example.net")["direct_reasons"],[])
        # A missing completed row can retry on the same day alongside new
        # candidates, but already credited rows remain excluded.
        state["daily_plan"]={"cycle_key":day,"candidates":["diagnostic.example.net","delta.example.net"]}
        state["domains"]["diagnostic.example.net"]=measured(day)
        state["domains"]["delta.example.net"]={"cycle_key":day}
        replay=augment(manifest,cats,reviews,exclusions,state,
                       {"new.example.net":{"reasons":["direct_traffic_candidate"]}},fresh=True)
        candidates={r["host"] for r in replay["targets"] if r["cohort"]!="weekly_unknown"}
        self.assertEqual(candidates,{"delta.example.net","geo.example.net","new.example.net"})

    def test_explicit_weekly_hold_schedule_is_diagnostic_only(self):
        day="2026-12-10"
        hold="held.vendor.net"
        rows=[target(hold),target("reject.vendor.net"),target("excluded.vendor.net"),
              target("protected.vendor.net"),target("foo.ru"),target("corporate.vendor.net","corporate_audit")]
        reviews={h["host"]:"hold" for h in rows}
        reviews["reject.vendor.net"]="reject"
        manifest={"event":"schedule","cycle_key":day,"targets":rows}
        cats={"RU":{},"BLOCK":{"domain":["protected.vendor.net"]}}
        state={"domains":{hold:measured("2026-12-09")}}
        out=augment(manifest,cats,reviews,{"excluded.vendor.net"},state,{},fresh=True)
        self.assertEqual([r["host"] for r in out["targets"]],[hold])
        self.assertEqual(out["targets"][0]["source"],"manual hold review only")
        self.assertEqual(out["targets"][0]["direct_reasons"],[])
        self.assertTrue(forbidden(hold,cats,reviews,set()))
        self.assertEqual(out["research_queue"],{})
        self.assertEqual(augment(dict(manifest,event="pull_request"),cats,reviews,{"excluded.vendor.net"},state,{},fresh=True)["targets"],[])

    def test_go_weekly_hold_wins_over_same_name_delta_and_corporate(self):
        from weekly_vpn_plan import reviewed_weekly_holds
        holds=reviewed_weekly_holds()
        self.assertIn("avito.io",holds)
        host="avito.io"
        manifest={"event":"schedule","cycle_key":"2026-12-10",
                  "targets":[target(host,"weekly_delta")]}
        new={host:{"reasons":["corporate_san_or_seed"]}}
        out=augment(manifest,{"RU":{}},{},set(),{"domains":{}},new,fresh=True,manual_holds=holds)
        self.assertEqual([r["host"] for r in out["targets"]],[host])
        row=out["targets"][0]
        self.assertEqual(row["cohort"],"weekly_hold")
        self.assertEqual(row["source"],"manual hold review only")
        self.assertEqual(row["direct_reasons"],[])
        self.assertEqual(row["research"]["reasons"],["corporate_san_or_seed"])
        rejected=augment(manifest,{"RU":{}},{host:"reject"},set(),{"domains":{}},new,fresh=True,manual_holds=holds)
        self.assertEqual(rejected["targets"],[])
        from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('retired_domains'); proposal = _w4_m.proposal
        registry={"schema_version":1,"domains":{host:proposal(host,"full:"+host,"2026-12-09","a"*64,["local/ru.txt"])}}
        retired=augment(manifest,{"RU":{}},{},set(),{"domains":{}},new,fresh=True,manual_holds=holds,
                        retirement_registry=registry)
        self.assertEqual(retired["targets"],[])
        full=augment(dict(manifest,event="workflow_dispatch",full_weekly_run=True),{"RU":{}},{},set(),
                     {"domains":{}},new,fresh=True,manual_holds=holds)
        self.assertEqual(full["targets"][0]["direct_reasons"],[])
        self.assertEqual(full["targets"][0]["source"],"manual hold review only")

    def test_verified_hold_cooldown_and_pending_retry(self):
        from datetime import date,timedelta
        from test_auto_promotion import daily_state,WEEK
        host="hold.vendor.net"
        state=daily_state(host)
        row=state["domains"][host]
        row["quarantine_status"]="active"
        for c in row["success_receipts"]:
            c.update(manual_hold=True,reasons=[])
        def plan(offset, saved=state):
            manifest=dict(cycle_key=(WEEK+timedelta(days=offset)).isoformat(),event="schedule",targets=[target(host)])
            return augment(manifest,{"RU":{}},{host:"hold"},set(),saved,{})["targets"]
        self.assertEqual(plan(1),[])
        self.assertEqual(plan(6),[])
        self.assertEqual([r["host"] for r in plan(7)],[host])
        pending=dict(state,vpn_pending={host:dict(cohort="weekly_hold",type="full",since=WEEK.isoformat())})
        self.assertEqual([r["host"] for r in plan(1,pending)],[host])
        row["success_receipts"][0].pop("manual_hold")
        self.assertEqual([r["host"] for r in plan(1)],[host])

    def test_evicted_candidate_cannot_reenter_research_queue(self):
        host="gone.example.net"
        metadata={"reasons":["direct_traffic_candidate"]}
        state={"domains":{host:measured("2026-12-08",status="evicted",verdict="UNREGISTERED")},
               "research_queue":{host:metadata}}
        manifest={"cycle_key":"2026-12-09","targets":[],"base_candidates":[target(host,"weekly_delta")]}
        out=augment(manifest,{"RU":{}},{},set(),state,{host:metadata},fresh=True)
        self.assertEqual(out["targets"],[])
        self.assertEqual(out["research_queue"],{})

    def test_reasonless_diagnostics_not_repeated_or_reserved(self):
        day="2026-12-09"
        previous="2026-12-08"
        rows=[target(f"candidate{i:02}.example.net","weekly_delta") for i in range(40)]
        rows+=[target("z-diagnostic.example.net"),target("z-confirm.example.net")]
        state={"domains":{"z-diagnostic.example.net":measured(previous),
                          "z-confirm.example.net":measured(previous,reasons=["ru_asn_ip"])}}
        out=augment({"cycle_key":day,"targets":rows},{"RU":{}},{},set(),state,{},fresh=True)
        names={r["host"] for r in out["targets"]}
        self.assertNotIn("z-diagnostic.example.net",names)
        self.assertIn("z-confirm.example.net",names)
        # All eligible rows fit in the resource-bounded run.
        self.assertEqual(len(names),41)

    def test_generation_bound_recovery_survives_monitor_suppression(self):
        from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('retired_domains'); proposal = _w4_m.proposal; recovery_event = _w4_m.recovery_event
        day="2027-02-01"
        retired="retired.vendor.net"
        restored="restored.vendor.net"
        stale="stale.vendor.net"
        entries={h:proposal(h,"full:"+h,"2027-01-01","a"*64,["local/ru.txt"])
                 for h in (retired,restored,stale)}
        event=recovery_event(entries[restored],"2027-01-31","b"*64)
        entries[restored].update(status="restored",history=[event])
        registry=dict(schema_version=1,domains=entries)
        domains={h:dict(source="published_parking",quarantine_status="excluded",parking_shadow_only=False,
                        retirement_operation_id=e["operation_id"]) for h,e in entries.items()}
        domains[stale]["retirement_operation_id"]="c"*64
        state=dict(domains=domains,recovery_applied={entries[restored]["operation_id"]:{}})
        manifest=dict(event="schedule",cycle_key=day,planned_at=day+"T00:00:00Z",
                      targets=[target(restored,"weekly_unknown")],archive_hosts=[restored])
        result=augment(manifest,{"RU":{"domain":[restored]}},{},set(),state,{},retirement_registry=registry)
        rows={r["host"]:r for r in result["targets"]}
        self.assertEqual(set(rows),{retired,restored})
        self.assertEqual(rows[retired]["cohort"],"retired_recovery")
        self.assertEqual(rows[retired]["retirement_operation_id"],entries[retired]["operation_id"])
        self.assertFalse(rows[retired]["published_rule"])
        self.assertEqual(rows[restored]["cohort"],"published_parking")
        self.assertTrue(rows[restored]["published_rule"])
        self.assertEqual(result["scheduler_lanes"]["3"],2)
        self.assertEqual(result["discovery_cohort"],[])
        self.assertEqual(augment(dict(manifest,event="pull_request"),{"RU":{"domain":[restored]}},
                                 {},set(),state,{},retirement_registry=registry)["targets"],[])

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

class PlannedAtAdmissionTest(unittest.TestCase):
    def test_planned_at_enforces_20h_and_absent_timestamp_is_compatible(self):
        import json
        from unittest.mock import patch
        from locked_geosite_inputs import native as real_native

        host = "recent.vendor.net"
        state = {"domains": {host: {
            "cycle_key": "2026-12-19",
            "last_checked_at": "2026-12-19T16:23:00Z",
            "last_asns": ["1", "2"],
            "last_run_id": "10",
            "last_status": "ALIVE_RU",
        }}}

        def run(manifest):
            with patch("locked_geosite_inputs.native", wraps=real_native) as native_spy:
                result = augment(manifest, {"RU": {}}, {}, set(), state, {}, fresh=True)
            calls = [call for call in native_spy.call_args_list
                     if call.args[:2] == ("vpn-effective-plan", "admit")]
            self.assertEqual(len(calls), 1)
            request = json.loads(calls[0].kwargs["raw"])
            return result, request

        manifest = {
            "cycle_key": "2026-12-20",
            "planned_at": "2026-12-20T06:10:00Z",
            "targets": [target(host, "weekly_delta", "domain")],
        }
        result, request = run(manifest)
        self.assertEqual(request["planned_at"], manifest["planned_at"])
        self.assertNotIn(host, {row["host"] for row in result["targets"]})

        legacy_manifest = dict(manifest)
        legacy_manifest.pop("planned_at")
        legacy_result, legacy_request = run(legacy_manifest)
        self.assertEqual(legacy_request["planned_at"], "")
        self.assertIn(host, {row["host"] for row in legacy_result["targets"]})
