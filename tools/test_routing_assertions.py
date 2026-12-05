import unittest
from pathlib import Path
from routing_assertions import matches, load, check

class RoutingAssertionsTests(unittest.TestCase):
    def test_exact_and_suffix_boundaries(self):
        rules = {"domain": ["api.example.com"], "domain_suffix": ["ru", "example.net"]}
        for host in ["api.example.com", "ru", "a.ru", "example.net", "a.example.net"]:
            self.assertTrue(matches(host, rules), host)
        for host in ["x.api.example.com", "example.com", "notru", "badexample.net", "example.net.org"]:
            self.assertFalse(matches(host, rules), host)

    def test_checked_in_fixture(self):
        data = load(Path(__file__).resolve().parents[1] / "tests/routing_assertions.yaml")
        self.assertIn("habr.com", data["must_not_match_ru"])
        self.assertIn("gosuslugi.ru", data["must_match_ru"])

    def test_regression_is_rejected(self):
        with self.assertRaises(ValueError):
            check(Path(__file__).resolve().parents[1] / "tests/routing_assertions.yaml",
                  {"domain_suffix": ["com"]}, "broken")
