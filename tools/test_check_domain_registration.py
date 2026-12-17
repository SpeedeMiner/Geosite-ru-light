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
                self.assertEqual(reg.registry_transport("parent", "example.com")["status"],"absent")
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
                reg.registry_transport("rdap", "https://example.com", 1048576)

class BatchTest(unittest.TestCase):
    def test_pinned_root_mapping_and_single_native_batch(self):
        hosts=[f"s{i}.example.co.uk" for i in range(5)]
        psl=MagicMock()
        psl.get_sld.return_value="example.co.uk"
        psl.get_tld.return_value="co.uk"
        expected={h:{"status":"unregistered","registrable_domain":"example.co.uk"} for h in hosts}
        with patch.object(reg,"icann_psl",return_value=psl) as load, \
             patch("discovery_cursor_artifact.native",return_value=json.dumps({"value":expected,"counts":{}}).encode()) as native:
            self.assertEqual(reg.batch(hosts+[hosts[0]]),expected)
        load.assert_called_once()
        native.assert_called_once()
        self.assertEqual(native.call_args.args,("vpn-evidence","registration","batch"))
        request=json.loads(native.call_args.kwargs["raw"])
        self.assertGreater(request.pop("budget"),359)
        self.assertEqual(request,dict(targets=[dict(host=h,root="example.co.uk") for h in hosts],domain_timeout=45,require_registry=False))

    def test_unavailable_psl_fails_closed_and_empty_batch_never_runs(self):
        with patch.object(reg,"icann_psl",side_effect=ValueError("unavailable")), \
             patch("discovery_cursor_artifact.native") as native:
            self.assertEqual(reg.batch(["example.com"])["example.com"]["reason"],"icann_psl_unavailable")
            self.assertEqual(reg.check("example.com")["reason"],"registrable_lookup_error")
            self.assertEqual(reg.batch([]),{})
            native.assert_not_called()

    def test_parking_flag_and_review_share_native_worker(self):
        hosts=["a.example.com","b.example.com"]
        with patch.object(reg,"registrable",return_value="example.com"), \
             patch("discovery_cursor_artifact.native",return_value=b'{"value":{"a.example.com":{"status":"inconclusive"}},"counts":{}}') as native:
            self.assertEqual(reg.check(hosts[0],require_registry=True)["status"],"inconclusive")
            self.assertTrue(json.loads(native.call_args.kwargs["raw"])["require_registry"])
            reg.review(hosts)
            self.assertEqual(native.call_args.args,("vpn-evidence","registration","review"))
            self.assertEqual(len(json.loads(native.call_args.kwargs["raw"])["targets"]),2)

if __name__=="__main__":
    unittest.main()
