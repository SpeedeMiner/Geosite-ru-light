import json
from pathlib import Path
import unittest
from fetch_official_endpoints import level0,validate_registry

FIXTURES=Path(__file__).resolve().parents[1]/"tests/fixtures/official-endpoints"

class TestOfficialEndpoints(unittest.TestCase):
    def test_registry(self):
        sources=validate_registry(json.loads((FIXTURES.parents[2]/"data/official-endpoint-sources.json").read_text()))
        self.assertGreaterEqual(len(sources),5)
        self.assertLessEqual(len(sources),10)
    def test_level0(self):
        cats={"RU":{"domain":["api.vendor.net"],"domain_suffix":["ru","covered.net"]},
              "BLOCK":{"domain_suffix":["blocked.net"]}}
        for host in ("example.com","api-staging.vendor.net","service.ru","api.vendor.net",
                     "child.covered.net","api.blocked.net","bad.vendor.net","child.banned.net"):
            self.assertIsNotNone(level0(host,cats,{"bad.vendor.net":"hold"},{"banned.net"}),host)
        self.assertIsNone(level0("auth.vendor.net",cats,{},set()))
        self.assertIsNotNone(level0("vendor.net",cats,{},set(),{"vendor.net"}))
        self.assertIsNone(level0("auth.vendor.net",cats,{},set(),{"vendor.net"}))

if __name__=="__main__":
    unittest.main()
