import unittest
from datetime import datetime

from weekly_vpn_daily_budget import KEY, LEGACY_KEY, reserve, verify_report, check_window, validate
from weekly_vpn_plan import RUN_TARGET_CAP
from domain_verification_codec import serialize, read_state


def plan(run, attempt, day, archive, candidates, tip="a"*40):
    rows = [dict(host=f"archive{i}.example.net", cohort="weekly_unknown", type="full") for i in range(archive)]
    rows += [dict(host=f"candidate{i}.example.net", cohort="weekly_hold", type="full") for i in range(candidates)]
    return dict(source_run=str(run), source_attempt=str(attempt), source_sha="b"*40,
                state_tip=tip, cycle_key=day, targets=rows, batch_count=(len(rows)+19)//20)


def add(state, p, sha="c"*64):
    return dict(state, **{KEY: reserve(state,p,sha,today=p["cycle_key"])})


class PlanBindingTest(unittest.TestCase):
    day="2026-12-14"

    def test_legacy_state_without_budget_or_bootstrap_is_readable_and_nonblocking(self):
        states=[{}, {LEGACY_KEY:dict(cycle_key=self.day,bootstrap_blocked=True,reservations=[])}]
        # A historically exhausted 80-target/four-shard ledger is valid
        # legacy State but has no influence on today's new plan.
        legacy_row=dict(run="1",attempt="1",base="b"*40,plan_sha256="c"*64,
                        prior_tip="a"*40,hosts=80,candidates=40,batches=4)
        states.append({LEGACY_KEY:dict(cycle_key=self.day,bootstrap_blocked=False,reservations=[legacy_row])})
        for state in states:
            state=dict(state,schema_version=2,domains={})
            self.assertEqual(read_state(serialize(state,version=3)),state)
            result=add(state,plan(2,1,self.day,37,123))
            self.assertEqual(result[KEY]["hosts"],160)
            self.assertEqual(result[KEY]["batches"],8)
            self.assertEqual(read_state(serialize(result,version=3)),result)

    def test_same_day_retry_and_next_day_bind_only_current_attempt(self):
        p=plan(1,1,self.day,10,10)
        state=add({},p)
        with self.assertRaisesRegex(ValueError,"already bound"):
            add(state,p)
        again=plan(1,2,self.day,30,100)
        state=add(state,again)
        report=dict(again,plan_sha256="c"*64,targets=130,rows=again["targets"][:-1])
        verify_report(state,report,again["targets"][-1:])
        for invalid in (dict(report,plan_sha256="d"*64),dict(report,source_attempt="1"),
                        dict(report,state_tip="d"*40)):
            with self.assertRaisesRegex(ValueError,"does not match"):
                verify_report(state,invalid,again["targets"][-1:])
        next_day=add(state,plan(2,1,"2026-12-15",0,1))
        self.assertEqual(next_day[KEY]["cycle_key"],"2026-12-15")
        with self.assertRaisesRegex(ValueError,"does not match"):
            verify_report(next_day,report,again["targets"][-1:])

    def test_zero_large_invalid_partition_and_stale_cycle(self):
        state=add({},plan(1,1,self.day,0,0))
        self.assertEqual(state[KEY]["hosts"],0)
        self.assertEqual(state[KEY]["batches"],0)
        state=add(state,plan(2,1,self.day,0,RUN_TARGET_CAP))
        with self.assertRaisesRegex(ValueError,"per-run"):
            add(state,plan(3,1,self.day,0,RUN_TARGET_CAP+1))
        with self.assertRaisesRegex(ValueError,"partition"):
            add(state,dict(plan(3,1,self.day,0,1),batch_count=0))
        with self.assertRaisesRegex(ValueError,"stale"):
            add(state,plan(3,1,"2026-12-13",0,1))
        with self.assertRaises(ValueError):
            validate({LEGACY_KEY:None})
        with self.assertRaisesRegex(ValueError,"UTC day"):
            reserve(state,plan(3,1,self.day,1,0),"c"*64,today="2026-12-15")

    def test_utc_start_window(self):
        for stamp, allowed in (("2026-12-14T23:49:59+00:00",True),
                               ("2026-12-14T23:50:00+00:00",False),
                               ("2026-12-15T00:00:00+00:00",False)):
            now=datetime.fromisoformat(stamp)
            if allowed:
                check_window(self.day,now=now)
            else:
                with self.assertRaisesRegex(ValueError,"UTC window"):
                    check_window(self.day,now=now)

    def test_scheduler_does_not_consult_old_spend_or_binding(self):
        from augment_weekly_vpn_plan import augment
        cats={"RU":{"domain_suffix":["ru"]}}
        new={f"new{i}.example.net":{"reasons":["corporate_san_or_seed"]} for i in range(3)}
        manifest=dict(cycle_key=self.day,event="schedule",targets=[])
        state=dict(domains={},**{LEGACY_KEY:dict(cycle_key=self.day,bootstrap_blocked=True,reservations=[])})
        out=augment(manifest,cats,{},set(),state,new)
        self.assertEqual({r["host"] for r in out["targets"]},set(new))
        self.assertEqual(out["batch_count"],1)
        bound=add(state,plan(1,1,self.day,40,120))
        again=augment(manifest,cats,{},set(),bound,new)
        self.assertEqual(again,out)

    def test_cancelled_binding_retains_unmeasured_candidate_without_credit(self):
        from unittest.mock import patch
        from persist_domain_verification import reserved_backlog
        from augment_weekly_vpn_plan import augment
        p=plan(1,1,self.day,1,1)
        p.update(research_queue={},scheduler_seen={},scheduler_first_observation={})
        state=dict(schema_version=2,domains={},**{
            LEGACY_KEY:dict(cycle_key=self.day,bootstrap_blocked=True,reservations=[])})
        with patch("persist_domain_verification.utc_day",return_value=self.day):
            bound=reserved_backlog(state,p,"c"*64)
        self.assertNotIn(LEGACY_KEY,bound)
        self.assertEqual(bound["domains"],{})
        self.assertNotIn("daily_plan",bound)
        self.assertEqual(set(bound["vpn_pending"]),{"candidate0.example.net"})
        # A later plan can continue new ordinary work without counting the
        # cancelled attempt, even when the old base candidates disappear.
        for day in (self.day,"2026-12-15"):
            result=augment(dict(cycle_key=day,event="schedule",targets=[]),
                           {"RU":{}},{},set(),bound,{})
            self.assertEqual([r["host"] for r in result["targets"]],["candidate0.example.net"])
        self.assertEqual(bound["domains"],{})
