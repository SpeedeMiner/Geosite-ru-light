import unittest
from unittest.mock import patch,MagicMock
import json
import check_domain_registration as reg

class NativeTransportTest(unittest.TestCase):
    def test_native_adapter_and_metrics(self):
        from pipeline_telemetry import COUNTERS
        from audit_parking_followup import parent_expiry_delegation
        with patch("discovery_cursor_artifact.native", return_value=json.dumps({
                "value":{"status":"absent","answers":[]},"counts":{"dns":5}}).encode()) as native:
            with patch.object(COUNTERS,"add") as add:
                self.assertEqual(reg.parent_dns("example.com")["status"],"absent")
                native.assert_called_once_with("vpn-evidence","registration","parent","example.com")
                add.assert_called_once_with("dns",5)
        with patch("discovery_cursor_artifact.native", return_value=b'{"value":{"status":"expired_delegation","matches":2},"counts":{}}') as native:
            self.assertEqual(parent_expiry_delegation("xn--h1ao.site")["matches"],2)
            native.assert_called_once_with("vpn-evidence","registration","expiry","xn--h1ao.site")
            with self.assertRaises(ValueError):
                parent_expiry_delegation("example.com")
        from publish_maintenance_prs import dns_children, absent_children, CHILD_LABELS, DNS_RESOLVERS
        rows = [{"host": label+".example.com", "resolver": server, "status":"nxdomain_soa"}
                for server in DNS_RESOLVERS for label in CHILD_LABELS]
        with patch("discovery_cursor_artifact.native", return_value=json.dumps({"value": rows, "counts": {}}).encode()) as native:
            self.assertTrue(absent_children("example.com", dns_children("example.com")))
            native.assert_called_once_with("vpn-evidence", "registration", "children", "example.com")
        with patch("discovery_cursor_artifact.native", return_value=b'{"value":null,"counts":{"rdap":1},"error":"timeout"}'):
            with self.assertRaises(ValueError):
                reg.read_https("https://example.com")

class BatchTest(unittest.TestCase):
    def test_deduplicates_icann_registrable_domain_and_bootstrap(self):
        hosts=[f"s{i}.example.co.uk" for i in range(5)]
        psl=MagicMock()
        psl.get_sld.return_value="example.co.uk"
        psl.get_tld.return_value="co.uk"
        with patch.object(reg,"icann_psl",return_value=psl) as psl_load, \
             patch.object(reg,"bootstrap",return_value={"uk":["https://rdap.example.net/"]}) as bootstrap, \
             patch.object(reg,"parent_dns",return_value={"status":"absent"}) as parent, \
             patch.object(reg,"read_https",return_value=(404,{"errorCode":404})) as rdap:
            results=reg.batch(hosts)
        self.assertEqual(set(results),set(hosts))
        self.assertTrue(all(x["status"]=="unregistered" and x["registrable_domain"]=="example.co.uk" for x in results.values()))
        psl_load.assert_called_once()
        bootstrap.assert_called_once()
        parent.assert_called_once_with("example.co.uk")
        rdap.assert_called_once_with("https://rdap.example.net/domain/example.co.uk")

    def test_delegation_never_reaches_negative_registry_check(self):
        result=reg.check("example.com",root_for=lambda h:h,dns_check=lambda h:{"status":"delegated"},
                         services_for=lambda:self.fail("registry must not be queried"))
        self.assertEqual(result["status"],"registered")

    def test_rate_limit_shared_server_and_tld(self):
        with patch.object(reg,"_next_request",{}),patch.object(reg.time,"monotonic",side_effect=[0,0,0.25,1,1,1,2]),patch.object(reg.time,"sleep") as sleep:
            reg.rate_limit("com","rdap.example.net")
            reg.rate_limit("net","rdap.example.net")
            reg.rate_limit("net","whois.example.net")
        self.assertEqual([call.args[0] for call in sleep.call_args_list],[0.75,1])

    def test_outer_deadline_survives_request_alarm(self):
        import time
        @reg.request_deadline
        def slow():
            time.sleep(1)
        with self.assertRaises(reg.RegistryDeadline):
            with reg.wall_limit(0.02,reg.RegistryDeadline()):
                slow()

if __name__=="__main__":
    unittest.main()
