import unittest
from weekly_vpn_canary import CONTROLS,evaluate

class CanaryTests(unittest.TestCase):
    def test_threshold_and_valid_tls(self):
        good={"hops":[{"tcp":True,"tls":True,"tls_verified":True,"tls_trust_store":"system","http":200,"body_sample":"content"}]}
        names=list(CONTROLS)
        self.assertEqual(evaluate({h:good for h in names[:3]})["status"],"HEALTHY")
        self.assertEqual(evaluate({names[0]:good})["status"],"VPN_EXIT_DEGRADED")
        self.assertEqual(evaluate({h:{"hops":[{"http":200}]} for h in names})["passed"],0)
        self.assertEqual(evaluate({h:dict(good,error="http_timeout") for h in names})["passed"],0)

    def test_receipt(self):
        from weekly_vpn_canary import valid_receipt
        good={"hops":[{"tcp":True,"tls":True,"tls_verified":True,"tls_trust_store":"system","http":200,"body_sample":"content"}]}
        report=evaluate({h:good for h in CONTROLS})
        self.assertTrue(valid_receipt({"pre":report,"post":report}))
        self.assertFalse(valid_receipt({"pre":report,"post":evaluate({})}))

    def test_200_challenges_and_parking_never_count(self):
        for body in ("<script>var __jhash_='test'</script>","this domain is parked","<html><body></body></html>"):
            obs={"hops":[{"tcp":True,"tls":True,"tls_verified":True,"tls_trust_store":"system","http":200,"body_sample":body}]}
            self.assertEqual(evaluate({h:obs for h in CONTROLS})["status"],"VPN_EXIT_DEGRADED")

    def test_fixed_russian_controls_and_missing_trust(self):
        self.assertEqual(set(CONTROLS),{"www.cbr.ru","www.rambler.ru","lenta.ru","www.interfax.ru","www.nalog.gov.ru"})
        obs={"hops":[{"tcp":True,"tls":True,"tls_verified":True,"http":200,"body_sample":"content"}]}
        self.assertEqual(evaluate({h:obs for h in CONTROLS})["passed"],0)

    def test_shared_asn_failure_and_exclusive_success(self):
        good={"hops":[{"tcp":True,"tls":True,"tls_verified":True,"tls_trust_store":"system","http":200,"body_sample":"content"}]}
        shared={"www.rambler.ru","lenta.ru"}
        self.assertEqual(evaluate({h:good for h in shared})["status"],"VPN_EXIT_DEGRADED")
        report=evaluate({h:good for h in set(CONTROLS)-shared})
        self.assertEqual(report["passed"],3)
        self.assertEqual(report["status"],"HEALTHY")
