import unittest
from datetime import date,timedelta
from weekly_vpn_scheduler import backoff,validate_backoff,select_candidates

class SchedulerTests(unittest.TestCase):
    def test_backoff_and_suspension(self):
        day=date(2026,12,10)
        for published in (True,False):
            previous={}
            for i,days in enumerate((3,7,14,30,60)):
                row=dict(last_status="UNKNOWN",source="external_candidate",rule_type="full:",cycle_key=day.isoformat(),published_rule=published)
                backoff(row,previous,day,{},published=published)
                validate_backoff(row)
                self.assertEqual(row["next_check_after"],(day+timedelta(days=days)).isoformat())
                self.assertEqual(row.get("vpn_suspended",False),not published and i>=2)
                previous=row
        previous={}
        for days in (2,4,4):
            row=dict(last_status="UNKNOWN",source="external_candidate",rule_type="full:",cycle_key=day.isoformat())
            backoff(row,previous,day,{"1":{"http":503}},published=False)
            self.assertEqual(row["next_check_after"],(day+timedelta(days=days)).isoformat())
            self.assertNotIn("vpn_suspended",row)
            previous=row


    def test_logical_state_validation_is_batched_and_excludes_receipt_bodies(self):
        from weekly_vpn_scheduler import validate_logical_state
        from unittest.mock import patch
        import json
        state = {
            "schema_version": 2,
            "domains": {"api.example.net": {
                "domain": "api.example.net", "rule_type": "full:",
                "source": "external_candidate", "quarantine_status": "active",
                "last_status": "ALIVE_RU", "last_run_id": "123",
                "last_asns": ["12389", "12714"],
                "consecutive_success_cycles": 1, "consecutive_failure_cycles": 0,
                "cycle_key": "2026-12-17", "last_checked_at": "2026-12-17T10:00:00Z",
                "success_receipts": [{"private": "receipt body must not cross"}],
                "failure_receipts": [{"private": "also excluded"}],
                "prohibited_receipts": [{"private": "prohibited receipt body must not cross"}],
            }},
            "daily_plan": {"cycle_key": "2026-12-17", "candidates": ["api.example.net"]},
            "retirement_archive": {}, "promotion_archive": {}, "recovery_applied": {},
            "scheduler_seen": {"api.example.net": "2026-12-17"},
            "vpn_pending": {}, "scheduler_first_observation": {},
        }
        with patch("discovery_cursor_artifact.native", return_value=b"{}\n") as native:
            validate_logical_state(state)
        self.assertEqual(native.call_args.args, ("vpn-effective-plan", "state-validate"))
        request = json.loads(native.call_args.kwargs["raw"])
        row = request["domains"]["api.example.net"]
        self.assertEqual(row["last_asns"], state["domains"]["api.example.net"]["last_asns"])
        self.assertNotIn("success_receipts", row)
        self.assertNotIn("failure_receipts", row)
        self.assertEqual(row["prohibited_receipts"], [None])
        self.assertNotIn("private", native.call_args.kwargs["raw"].decode())
        self.assertEqual(request["daily_plan"], state["daily_plan"])
        self.assertEqual(request["recovery_applied"], {})

        state["domains"]["api.example.net"]["prohibited_receipts"] = {"private": "invalid receipt body"}
        with patch("discovery_cursor_artifact.native", return_value=b"{}\n") as native:
            validate_logical_state(state)
        projected = json.loads(native.call_args.kwargs["raw"])["domains"]["api.example.net"]
        self.assertEqual(projected["prohibited_receipts"], "invalid-prohibited-receipts")
        self.assertNotIn("private", native.call_args.kwargs["raw"].decode())

    def test_state_history_validation_is_batched_and_minimal(self):
        from weekly_vpn_scheduler import validate_history_state
        from unittest.mock import patch
        import json
        state = {
            "domains": {"api.example.net": {
                "cycle_key": "2026-12-10", "vpn_failure_kind": "stable",
                "vpn_stability": 3, "next_check_after": "2026-12-24",
                "source": "external_candidate", "success_receipts": [{"private": "must not cross boundary"}],
                "registration_retry": {"status": "registered", "checked_cycle": "2026-12-10", "next_cycle": "2026-12-17"},
                "quarantine_status": "quarantined", "consecutive_failure_cycles": 3,
            }},
            "scheduler_seen": {"api.example.net": "2026-12-10"},
            "vpn_pending": {"pending.example.net": {"cohort": "retired_recovery", "type": "domain", "since": "2026-12-10"}},
            "scheduler_first_observation": {"api.example.net": {
                "first_seen_at": "2026-12-10T10:00:00Z", "first_source": "corporate_audit", "first_seen_quality": "observed"}},
        }
        with patch("discovery_cursor_artifact.native", return_value=b"{}\n") as native:
            validate_history_state(state)
        self.assertEqual(native.call_args.args, ("vpn-effective-plan", "state-history-validate"))
        request = json.loads(native.call_args.kwargs["raw"])
        self.assertNotIn("success_receipts", request["domains"]["api.example.net"])
        self.assertNotIn("private", native.call_args.kwargs["raw"].decode())
        self.assertEqual(request["vpn_pending"], state["vpn_pending"])
        self.assertEqual(request["scheduler_first_observation"], state["scheduler_first_observation"])

        with patch("discovery_cursor_artifact.native", return_value=b"{}\n") as native:
            validate_backoff({"cycle_key": "2026-12-10", "vpn_failure_kind": "stable",
                               "vpn_stability": 3, "next_check_after": "2026-12-24"})
        self.assertIn("validation.example.net", json.loads(native.call_args.kwargs["raw"]).get("domains", {}))

    def test_native_history_batch_retains_legacy_and_pending_origins(self):
        from weekly_vpn_scheduler import history_batch, history_request, backoff_request
        from unittest.mock import patch
        import json
        row=dict(source="external_candidate",last_checked_at="2026-12-16T00:00:00Z",
                 legacy_weekly=dict(source="unknown_rotation",failure_receipts=[dict(checked_at="2026-12-12T05:00:00+05:00")]),
                 previous_daily_cycle=dict(source="corporate_audit",last_checked_at="2026-12-13T00:00:00Z"),
                 success_receipts=[dict(checked_at="2026-12-14T00:00:00Z",secret="never transfer")],
                 arbitrary_evidence=dict(checked_at="2020-01-01T00:00:00Z"))
        research=dict(first_seen_at="2026-12-12T00:00:00Z",first_source="external_candidate",first_seen_quality="observed")
        pending=dict(first_seen_at="2026-12-11T00:00:00Z",first_source="corporate_audit")
        request=history_request(row,research=research,checked_at="2026-12-17T00:00:00Z",source="external_candidate",pending=[pending])
        request.update(backoff_request(dict(last_status="UNKNOWN",source="external_candidate",rule_type="full:"),{},date(2026,12,17),{"1":{"http":503}},published=False))
        self.assertNotIn("never transfer",json.dumps(request))
        self.assertNotIn("2020-01-01",json.dumps(request))
        result=history_batch([request])[0]
        self.assertEqual(result,dict(first_seen_at="2026-12-11T00:00:00+00:00",first_source="corporate_audit",first_seen_quality="retained_only",vpn_failure_kind="temporary",vpn_stability=1,next_check_after="2026-12-19"))
        # Chunk large State backfills rather than launching one process per host.
        with patch("discovery_cursor_artifact.native",side_effect=lambda *args,**kw: json.dumps([{}]*len(json.loads(kw["raw"]))).encode()) as native:
            self.assertEqual(history_batch([request]*1025),[{}]*1025)
        self.assertEqual(native.call_count,3)
        with patch("discovery_cursor_artifact.native",return_value=b'[{"quarantine_status":"promoted"}]'):
            with self.assertRaises(ValueError): history_batch([request])

    def test_native_registration_schedule_retries_and_cap(self):
        from weekly_vpn_scheduler import registration_schedule
        rows={f"h{i:02}.example.net":dict(published=False,cycle="2026-12-10",retry=None) for i in range(45)}
        rows["archive.example.net"]=dict(published=True,cycle="2026-12-16",retry=None)
        rows["waiting.example.net"]=dict(published=True,cycle="2026-12-15",retry=dict(status="registered",checked_cycle="2026-12-15",next_cycle="2026-12-22"))
        result=registration_schedule(rows,date(2026,12,17),daily=True)
        self.assertEqual(result["due"],["archive.example.net"]+[f"h{i:02}.example.net" for i in range(39)])
        self.assertEqual(result["retry"]["inconclusive"]["next_cycle"],"2026-12-20")
        self.assertEqual(result["retry"]["registered"]["next_cycle"],"2026-12-24")
        rows["waiting.example.net"]["retry"]["next_cycle"]="2027-01-01"
        with self.assertRaises(ValueError): registration_schedule(rows,date(2026,12,17),daily=True)
        from unittest.mock import patch
        with patch("discovery_cursor_artifact.native",return_value=b'{"due":["off-plan.example.net"],"retry":{}}'):
            with self.assertRaises(ValueError): registration_schedule(rows,date(2026,12,17),daily=False)

    def test_native_prescreen_counters_and_unknown(self):
        import json
        from unittest.mock import patch
        from locked_geosite_inputs import Counters,FIELDS,NOT
        from weekly_vpn_scheduler import prescreen
        counts=dict.fromkeys(FIELDS,0)
        counts.update(dns=1,tcp=1,tls=1,http=1)
        rows=[dict(host="good.vendor.net",health=dict(dns=True,tls=True,http=302),operation_counts=counts),
              dict(host="slow.vendor.net",health=None,operation_counts=None)]
        c=Counters()
        with patch("discovery_cursor_artifact.native",return_value=json.dumps(rows).encode()) as native:
            out=prescreen(["slow.vendor.net"],["good.vendor.net"],date(2026,12,17),counters=c,go_binary="/trusted/delta")
        self.assertEqual(out,{"good.vendor.net":dict(dns=True,tls=True,http=302),"slow.vendor.net":{}})
        self.assertEqual(c.snapshot(),dict.fromkeys(FIELDS,NOT))
        self.assertEqual(native.call_args.args,("vpn-effective-plan","prescreen"))
        self.assertEqual(native.call_args.kwargs["go_binary"],"/trusted/delta")
        self.assertEqual(json.loads(native.call_args.kwargs["raw"]),dict(suspended=["slow.vendor.net"],published=["good.vendor.net"],day="2026-12-17"))

    def test_lanes_and_tail_age(self):
        day=date(2026,12,10)
        confirm={f"day{i}.example.net" for i in range(20)}
        high={f"fresh{i}.example.net" for i in range(50)}
        tail={f"tail{i}.example.net" for i in range(20)}
        archive={f"archive{i}.example.net" for i in range(37)}
        targets={h:dict(direct_reasons=["trusted_external_ru_feed"] if h in high|confirm else []) for h in confirm|high|tail|archive}
        oldest="tail0.example.net"
        seen={oldest:(day-timedelta(days=35)).isoformat()}
        keep,lanes=select_candidates(targets,archive,{},seen,day,{},confirm,[],[],40)
        self.assertEqual(len(lanes[1]),20)
        self.assertGreaterEqual(len(lanes[2]),8)
        self.assertEqual(len(lanes[4]),37)
        self.assertEqual(len(lanes[5]),4)
        self.assertIn(oldest,lanes[5])
        self.assertEqual(len(keep),77)
        self.assertEqual((keep,lanes),select_candidates(dict(reversed(list(targets.items()))),archive,{},seen,day,{},confirm,[],[],40))

    def test_tail_is_reserved_before_high_and_pending_does_not_supply_direct_reason(self):
        day=date(2026,12,10)
        old={f"old{i}.example.net" for i in range(4)}
        fresh={f"new{i}.example.net" for i in range(50)}
        targets={h:dict(direct_reasons=["trusted_external_ru_feed"]) for h in old|fresh}
        seen={h:(day-timedelta(days=30)).isoformat() for h in old}
        keep,lanes=select_candidates(targets,set(),{},seen,day,{},[],[],[],40)
        self.assertEqual(set(lanes[5]),old)
        self.assertEqual(len(keep),40)
        self.assertGreaterEqual(len(set(lanes[2])&fresh),8)
        keep,lanes=select_candidates({h:targets[h] for h in fresh},set(),{}, {},day,{},[],[],[],40)
        self.assertEqual(lanes[5],[])
        self.assertEqual(len(keep),36)
        retries={f"retry{i}.example.net":dict(since=(day-timedelta(days=2)).isoformat()) for i in range(8)}
        targets={h:dict(direct_reasons=[]) for h in retries}
        keep,lanes=select_candidates(targets,set(),{}, {},day,retries,[],[],[],40)
        self.assertEqual(keep,set(retries))
        self.assertTrue(all(not targets[h]["direct_reasons"] for h in keep))

    def test_eligible_tail_uses_only_spare_candidate_capacity(self):
        day=date(2026,12,14)
        hosts={f"candidate{i:02}.example.net" for i in range(71)}
        oldest="candidate00.example.net"
        seen={oldest:(day-timedelta(days=35)).isoformat()}
        targets={h:dict(direct_reasons=[]) for h in hosts}
        archive={f"archive{i}.example.net" for i in range(36)}
        targets.update({h:dict(direct_reasons=[]) for h in archive})
        before=dict(targets)
        for cap in (0,1,16,40):
            keep,lanes=select_candidates(targets,archive,{},seen,day,{},[],[],[],cap)
            self.assertEqual(len(keep),len(archive)+cap)
            self.assertEqual(set(lanes[4]),archive)
            self.assertEqual(len(lanes[5]),cap)
            self.assertEqual(len(keep),sum(map(len,lanes.values())))
            if cap:
                self.assertIn(oldest,lanes[5])
            self.assertEqual((keep,lanes),select_candidates(dict(reversed(list(targets.items()))),archive,{},seen,day,{},[],[],[],cap))
        self.assertEqual(targets,before)
        self.assertTrue(all(not targets[h]["direct_reasons"] for h in hosts))
