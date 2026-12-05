import unittest
from weekly_vpn_canary import CONTROLS,evaluate

class CanaryTests(unittest.TestCase):
    def test_threshold_and_valid_tls(self):
        good={"hops":[{"tcp":True,"tls":True,"tls_verified":True,"http":200,"body_sample":"content"}]}
        names=list(CONTROLS)
        self.assertEqual(evaluate({h:good for h in names[:3]})["status"],"HEALTHY")
        self.assertEqual(evaluate({names[0]:good})["status"],"VPN_EXIT_DEGRADED")
        self.assertEqual(evaluate({h:{"hops":[{"http":200}]} for h in names})["passed"],0)
        self.assertEqual(evaluate({h:dict(good,error="http_timeout") for h in names})["passed"],0)

    def test_receipt(self):
        from weekly_vpn_canary import valid_receipt
        good={"hops":[{"tcp":True,"tls":True,"tls_verified":True,"http":200,"body_sample":"content"}]}
        report=evaluate({h:good for h in CONTROLS})
        self.assertTrue(valid_receipt({"pre":report,"post":report}))
        self.assertFalse(valid_receipt({"pre":report,"post":evaluate({})}))
