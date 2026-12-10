import unittest
from check_domain_registration import check

class ParkingScopeTest(unittest.TestCase):
    def check(self,rdap_result,require=True):
        return check("old.example.net",root_for=lambda h:"example.net",
                     dns_check=lambda h:{"status":"delegated","answers":[]},
                     services_for=lambda:{},rdap_check=lambda h,s:rdap_result,
                     require_registry=require)
    def test_registry_identity_required(self):
        for result in ({"status":"inconclusive"},{"status":"absent","http":404},{"status":"no_bootstrap"}):
            self.assertEqual(self.check(result)["status"],"inconclusive")
        self.assertEqual(self.check({"status":"registered","http":200})["status"],"registered")
        self.assertEqual(self.check({"status":"inconclusive"},require=False)["status"],"registered")
