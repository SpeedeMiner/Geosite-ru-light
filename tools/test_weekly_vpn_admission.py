import unittest
from weekly_vpn_admission import ANCHOR,QUOTA,inject_gate,validate_batch
from weekly_vpn_utls import finish_evidence_code

class AdmissionTest(unittest.TestCase):
    def test_hook_precedes_quota_and_fails_closed(self):
        source='exit_info["asn_conflict"] = exit_asn_conflict\n'+ANCHOR+'\n'+QUOTA
        patched=inject_gate(source)
        self.assertLess(patched.index('_geosite_admission_gate(exit_info)'),patched.index(QUOTA))
        self.assertIn('attempt_deadline - 4.0',patched)
        for broken in (source.replace(QUOTA,"other"),source+ANCHOR,source.replace('exit_info["asn_conflict"] = exit_asn_conflict','')):
            with self.assertRaises(ValueError):
                inject_gate(broken)

    def test_post_canary_failure_replaced_without_consuming_quota(self):
        accepted=[]
        observations=[]
        attempted=[]
        def check(probe,asn,phase):
            return {"status":"VPN_EXIT_DEGRADED" if asn==28812 and phase=="post" else "HEALTHY"}
        for asn in (12389,28812,12714):
            if len(accepted)==2:
                break
            attempted.append(asn)
            try:
                batch,pre,post=validate_batch(asn,None,lambda:[{"host":"example.com","verdict":"HTTPS_INVALID","asn":asn}],check)
            except ValueError:
                continue
            accepted.append(asn)
            observations.extend(batch)
        self.assertEqual(attempted,[12389,28812,12714])
        self.assertEqual(accepted,[12389,12714])
        self.assertEqual([r["asn"] for r in observations],accepted)
        summary={"upstream_state":"COMPLETE","measurements":2,"attempted_urls":1,"verified_exits":[
            {"asn":12389,"ip":"89.204.90.74","urls":1,"http_responses":0},
            {"asn":12714,"ip":"178.163.116.157","urls":1,"http_responses":0}]}
        self.assertEqual(finish_evidence_code(0,summary,2,1),0)
