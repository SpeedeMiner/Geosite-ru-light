import unittest
from datetime import datetime, timezone

from weekly_vpn_daily_budget import KEY, reserve, remaining, totals, verify_report, check_window


def plan(run, attempt, day, archive, candidates, tip="a"*40):
    rows = [dict(host=f"archive{i}.example.net", cohort="weekly_unknown") for i in range(archive)]
    rows += [dict(host=f"candidate{i}.example.net", cohort="weekly_hold") for i in range(candidates)]
    return dict(source_run=str(run), source_attempt=str(attempt), source_sha="b"*40,
                state_tip=tip, cycle_key=day, targets=rows, batch_count=(len(rows)+19)//20)


def add(state, p, sha="c"*64):
    return dict(state, **{KEY: reserve(state,p,sha,today=p["cycle_key"])})


class DailyReservationTest(unittest.TestCase):
    day="2026-12-14"

    def ready(self):
        return add({},plan(1,1,"2026-12-13",0,0))

    def test_bootstrap_blocks_unaccounted_old_runs_until_tomorrow(self):
        self.assertEqual(remaining({},self.day),(0,0))
        with self.assertRaisesRegex(ValueError,"remaining"):
            add({},plan(1,1,self.day,1,0))
        state=add({},plan(1,1,self.day,0,0))
        self.assertEqual(remaining(state,self.day),(0,0))
        self.assertEqual(remaining(state,"2026-12-15"),(80,40))

    def test_historical_64_targets_four_shards_no_refund_for_failed_shard(self):
        # Replay reservation counts, not fabricated live measurements.
        state=add(self.ready(),plan(49232063334,1,self.day,36,10))
        self.assertEqual(remaining(state,self.day),(20,30))
        state=add(state,plan(49257115989,1,self.day,18,0))
        self.assertEqual(totals(state[KEY]),dict(hosts=64,candidates=10,batches=4,
                                                charged_attempts=24,asn_skips=40))
        self.assertEqual(remaining(state,self.day),(0,30))
        with self.assertRaisesRegex(ValueError,"remaining"):
            add(state,plan(49282302293,1,self.day,0,1))
        self.assertEqual(add(state,plan(49282302293,1,self.day,0,0)),state)
        self.assertEqual(remaining(state,"2026-12-15"),(80,40))

    def test_retries_and_partial_result_never_refund(self):
        p=plan(1,1,self.day,10,10)
        state=add(self.ready(),p)
        with self.assertRaisesRegex(ValueError,"already reserved"):
            add(state,p)
        again=plan(1,2,self.day,10,10)
        state=add(state,again)
        self.assertEqual(remaining(state,self.day),(40,20))
        report=dict(p,plan_sha256="c"*64,targets=20,rows=p["targets"][:-1])
        verify_report(state,report,p["targets"][-1:])
        with self.assertRaisesRegex(ValueError,"does not match"):
            verify_report(state,dict(report,plan_sha256="d"*64),p["targets"][-1:])
        self.assertEqual(remaining(state,self.day),(40,20))

    def test_invalid_ledger_stale_day_and_candidate_cap(self):
        state=add(self.ready(),plan(1,1,self.day,0,40))
        self.assertEqual(remaining(state,self.day),(40,0))
        with self.assertRaisesRegex(ValueError,"remaining"):
            add(state,plan(2,1,self.day,0,1))
        with self.assertRaisesRegex(ValueError,"stale"):
            remaining(state,"2026-12-13")
        with self.assertRaises(ValueError):
            remaining({KEY:None},self.day)
        with self.assertRaisesRegex(ValueError,"UTC day"):
            reserve(state,plan(2,1,self.day,1,0),"c"*64,today="2026-12-15")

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

    def test_scheduler_spare_capacity_and_exhausted_noop(self):
        from augment_weekly_vpn_plan import augment
        cats={"RU":{"domain_suffix":["ru"]}}
        new={f"new{i}.example.net":{"reasons":["corporate_san_or_seed"]}
             for i in range(3)}
        manifest=dict(cycle_key=self.day,event="schedule",targets=[])
        first=add(self.ready(),plan(49232063334,1,self.day,36,10))
        first["domains"]={}
        out=augment(manifest,cats,{},set(),first,new,daily_budget=remaining(first,self.day))
        self.assertEqual({r["host"] for r in out["targets"]},set(new))
        self.assertEqual(out["batch_count"],1)
        exhausted=add(first,plan(49257115989,1,self.day,18,0))
        out=augment(manifest,cats,{},set(),exhausted,new,daily_budget=remaining(exhausted,self.day))
        self.assertEqual(out["targets"],[])
        self.assertEqual(out["batch_count"],0)
        self.assertEqual(set(out["research_queue"]),set(new))
        self.assertEqual(set(out["deferred_candidates"]),set(new))
