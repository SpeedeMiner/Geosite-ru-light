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
        self.assertEqual(set(CONTROLS),{"www.rbc.ru","www.cbr.ru","mail.ru","www.rambler.ru","www.rt.ru"})
        obs={"hops":[{"tcp":True,"tls":True,"tls_verified":True,"http":200,"body_sample":"content"}]}
        self.assertEqual(evaluate({h:obs for h in CONTROLS})["passed"],0)

    def test_diagnostics_never_change_fixed_admission(self):
        from weekly_vpn_canary import DIAGNOSTIC_CANDIDATES,check_diagnostic,valid_receipt
        from unittest.mock import patch
        good={"hops":[{"tcp":True,"tls":True,"tls_verified":True,"tls_trust_store":"system","http":200,"body_sample":"content","url":"https://www.cbr.ru/"}]}
        calls=[]
        def probe(names):
            calls.append(names)
            return {h:good for h in DIAGNOSTIC_CANDIDATES}
        with patch("builtins.print") as printed:
            report=check_diagnostic(probe,12389,"pre")
        self.assertEqual(report["passed"],2)
        self.assertEqual(report["status"],"VPN_EXIT_DEGRADED")
        self.assertFalse(valid_receipt({"pre":report,"post":report}))
        self.assertEqual(len(calls),2)
        self.assertEqual(set(calls[0]),set(CONTROLS)|set(DIAGNOSTIC_CANDIDATES))
        self.assertEqual(sum(str(c.args[0]).startswith("VPN_CANARY_CANDIDATE ") for c in printed.call_args_list),2*len(DIAGNOSTIC_CANDIDATES))
