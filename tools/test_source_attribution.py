import unittest
from audit_source_attribution import covered,delta

class AttributionTest(unittest.TestCase):
    def test_label_boundary_and_types(self):
        old={"domain":["a.example.com","notexample.net"],"domain_suffix":["example.net"]}
        new={"domain":["example.net"],"domain_suffix":["example.com"]}
        self.assertEqual(delta(old,new),["domain:example.net","full:notexample.net"])
        self.assertFalse(covered("notexample.com",{"domain_suffix":["example.com"]}))
        self.assertFalse(covered("example.net",{"domain":["example.net"]},True))
