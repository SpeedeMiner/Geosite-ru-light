import copy
import unittest
from weekly_vpn_utls import finish_evidence_code

class CompleteNegativeEvidenceTest(unittest.TestCase):
    def test_two_complete_exits_without_http_responses(self):
        summary = {"upstream_state":"COMPLETE", "measurements":12, "attempted_urls":6,
                   "verified_exits":[{"asn":12389,"ip":"89.204.90.74","urls":6,"http_responses":0},
                                     {"asn":8416,"ip":"178.163.116.157","urls":6,"http_responses":0}]}
        self.assertEqual(finish_evidence_code(0,summary,2,6),0)
        self.assertEqual(finish_evidence_code(1,summary,2,6),1)
        self.assertEqual(finish_evidence_code(124,summary,2,6),124)
        for changes in ({"upstream_state":"INCOMPLETE"},{"measurements":11},
                        {"attempted_urls":5},{"verified_exits":summary["verified_exits"][:1]}):
            self.assertNotEqual(finish_evidence_code(0,dict(summary,**changes),2,6),0)
        for changes in ({"asn":12389},{"ip":"89.204.90.74"},{"urls":5},{"ip":"127.0.0.1"}):
            modified=copy.deepcopy(summary)
            modified["verified_exits"][1].update(changes)
            self.assertNotEqual(finish_evidence_code(0,modified,2,6),0)

if __name__ == "__main__":
    unittest.main()
