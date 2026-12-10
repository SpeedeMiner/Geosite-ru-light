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
