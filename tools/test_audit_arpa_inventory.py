import unittest
from audit_arpa_inventory import inventory

class TestArpaInventory(unittest.TestCase):
    def test_typed_floor_and_sources(self):
        report=inventory({"domain":["x.in-addr.arpa","api.vendor.net"],"domain_suffix":["ip6.arpa"]},
                         {"domain_suffix":["in-addr.arpa"],"domain":["ip6.arpa"]},
                         {"domain":set(),"domain_suffix":{"in-addr.arpa","ip6.arpa"}},
                         {"domain":{"x.in-addr.arpa"},"domain_suffix":set()})
        self.assertEqual(report["observed_count"],2)
        self.assertEqual(report["floor_exact_typed"],0)
        self.assertEqual(report["floor_effective_coverage"],1)
        self.assertEqual(report["rows"][0]["source_exact_typed"],["yularzhi|private"])
        self.assertFalse(report["production_authorization"])
