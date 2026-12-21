import json
import subprocess
import unittest
from unittest.mock import patch

from weekly_vpn_dns_prefilter import screen_targets
from weekly_vpn_utls import shard_health


class DNSPrefilterTests(unittest.TestCase):
    def test_only_confirmed_reasons_are_removed(self):
        targets = [{"host": h} for h in ("a.example", "b.example", "c.example")]
        rows = [{"host": "a.example", "dns_reason": "dns_nxdomain_confirmed"},
                {"host": "b.example", "dns_reason": "dns_bogon_ip"}, {"host": "c.example"}]
        with patch("weekly_vpn_dns_prefilter.subprocess.run",
                   return_value=subprocess.CompletedProcess([], 0, json.dumps(rows))):
            kept, skipped = screen_targets(targets, "probe")
        self.assertEqual(kept, targets[2:])
        self.assertEqual(len(skipped), 2)

    def test_invalid_or_failed_screen_retains_every_target(self):
        targets = [{"host": "a.example"}]
        for response in ('[{"host":"wrong.example","dns_reason":"dns_bogon_ip"}]',
                         '[{"host":"a.example","dns_reason":"dns_servfail"}]', "bad json"):
            with patch("weekly_vpn_dns_prefilter.subprocess.run",
                       return_value=subprocess.CompletedProcess([], 0, response)):
                self.assertEqual(screen_targets(targets, "probe"), (targets, {}))
        with patch("weekly_vpn_dns_prefilter.subprocess.run", side_effect=subprocess.TimeoutExpired("probe", 90)):
            self.assertEqual(screen_targets(targets, "probe"), (targets, {}))

    def test_shard_health_requires_all_checks_and_success_exit(self):
        report = dict(healthy=True, ru_https=True, global_https=True, doh=True)
        with patch("weekly_vpn_utls.subprocess.run", return_value=subprocess.CompletedProcess([], 0, json.dumps(report))):
            self.assertTrue(shard_health("probe", "tun0"))
        for code, data in ((42, report), (0, dict(report, doh=False)), (0, {})):
            with patch("weekly_vpn_utls.subprocess.run", return_value=subprocess.CompletedProcess([], code, json.dumps(data))):
                self.assertFalse(shard_health("probe", "tun0"))


if __name__ == "__main__":
    unittest.main()
