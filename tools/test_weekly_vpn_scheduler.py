import unittest
from datetime import date,timedelta
from weekly_vpn_scheduler import backoff,validate_backoff,priority_key,select_candidates,revived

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
        self.assertTrue(revived({"last_status":"HTTPS_INVALID"},{"tls":True}))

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
        self.assertEqual(priority_key(oldest,targets[oldest],{},seen,day,{},5)[2],-40)
        self.assertEqual((keep,lanes),select_candidates(dict(reversed(list(targets.items()))),archive,{},seen,day,{},confirm,[],[],40))
