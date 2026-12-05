import unittest
from augment_weekly_vpn_plan import augment

class ResearchQueueTest(unittest.TestCase):
    def test_queue_filter_and_revisit(self):
        manifest={"targets":[]}
        categories={"RU":{"domain_suffix":["ru"]},"BLOCK":{"domain":["blocked.example.com"]},"GITHUB":{"domain_suffix":["github.com"]}}
        new={h:{"reasons":["corporate_san_or_seed"]} for h in ["ok.example.net","a.ru","blocked.example.com","api.github.com","forum.4pda.to","held.example.net"]}
        s={"domains":{}}
        out=augment(manifest,categories,{"held.example.net":"hold"},{"4pda.to"},s,new)
        self.assertEqual([r["host"] for r in out["targets"]],["ok.example.net"])
        self.assertEqual(out["targets"][0]["type"],"full")
        again=augment(manifest,categories,{},{"4pda.to"},{"domains":{},"research_queue":out["research_queue"]},{})
        self.assertEqual(again["targets"],out["targets"])
