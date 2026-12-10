import unittest
import math
from discovery_graph import DiscoveryGraph, rotate_inventory

class DiscoveryGraphTest(unittest.TestCase):
    def test_limits(self):
        graph = DiscoveryGraph([("A", "a.ru")], {"shared.net"})
        self.assertFalse(graph.observe("a.ru", "child.a.ru", "TLS_SAN"))
        self.assertFalse(graph.observe("a.ru", "child.sber", "CT_SAN"))
        self.assertFalse(graph.observe("a.ru", "x.shared.net", "DNS_CNAME"))
        self.assertFalse(graph.observe("x.shared.net", "other.com", "TLS_SAN"))
        self.assertFalse(graph.observe("a.ru", "large.com", "CT_SAN", certificate_roots=51))
        self.assertTrue(graph.observe("a.ru", "first.com", "TLS_SAN"))
        self.assertTrue(graph.observe("first.com", "second.com", "DNS_CNAME"))
        self.assertFalse(graph.observe("second.com", "third.com", "TLS_SAN"))
        before = graph.artifact()
        graph.observe("a.ru", "first.com", "TLS_SAN")
        self.assertEqual(before, graph.artifact())
        self.assertEqual(graph.artifact()["depth"]["second.com"], 2)

    def test_inventory_not_a_pivot_and_artifact_validation(self):
        from validate_discovery_artifact import validate
        graph = DiscoveryGraph([("A", "seed.ru")], {"shared.net"})
        graph.inventory("inventory.example.net")
        graph.infrastructure("inventory.example.net", ["8.8.8.8"], ["AS100"])
        self.assertFalse(graph.observe("inventory.example.net", "unrelated.com", "CT_SAN"))
        self.assertTrue(graph.observe("seed.ru", "first.example.net", "TLS_SAN"))
        self.assertFalse(graph.observe("seed.ru", "edge.shared.net", "DNS_CNAME"))
        self.assertTrue(graph.observe("first.example.net", "second.example.net", "DNS_HTTPS"))
        result = validate(graph.artifact(), [{"domain":"inventory.example.net"},
                                              {"domain":"first.example.net"}],
                          {"seed.ru"}, {"shared.net"}, {"schema_version":1})
        self.assertEqual(result["max_observed_depth"], 2)
        self.assertFalse(result["authorization"])
        with self.assertRaises(ValueError):
            validate(graph.artifact(), [{"domain":"edge.shared.net"}], {"seed.ru"},
                     {"shared.net"}, {"schema_version":1})

    def test_rotation(self):
        for n in (1, 24, 25, 26, 51, 103):
            inventory = ["x%04d.com" % i for i in range(n)]
            seen = set()
            cursor = ""
            for _ in range(math.ceil(n / 25)):
                names, cursor = rotate_inventory(reversed(inventory), 25, cursor)
                seen.update(names)
            self.assertEqual(seen, set(inventory))

if __name__ == "__main__":
    unittest.main()
