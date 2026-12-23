import unittest
from unittest.mock import patch,MagicMock
import json
import check_domain_registration as reg

class NativeTransportTest(unittest.TestCase):
    def test_native_adapter_and_metrics(self):
        from locked_geosite_inputs import COUNTERS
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
        psl={h:{"root":"example.co.uk","shared_zone":False} for h in hosts}
        expected={h:{"status":"unregistered","registrable_domain":"example.co.uk"} for h in hosts}
        with patch("discovery_cursor_artifact.native",side_effect=[
                json.dumps({"value":psl,"counts":{}}).encode(),
                json.dumps({"value":expected,"counts":{}}).encode()]) as native:
            self.assertEqual(reg.batch(hosts+[hosts[0]]),expected)
        self.assertEqual(native.call_count,2)
        self.assertEqual(native.call_args_list[0].args,("vpn-evidence","registration","psl"))
        self.assertEqual(json.loads(native.call_args_list[0].kwargs["raw"]),{"hosts":hosts})
        self.assertEqual(native.call_args_list[1].args,("vpn-evidence","registration","batch"))
        request=json.loads(native.call_args_list[1].kwargs["raw"])
        self.assertGreater(request.pop("budget"),359)
        self.assertEqual(request,dict(targets=[dict(host=h,root="example.co.uk") for h in hosts],domain_timeout=45,require_registry=False))

    def test_psl_native_adapter_bounds_and_validates_rows(self):
        hosts=[f"h{i}.example.com" for i in range(300)]
        def answer(*args,raw=None):
            rows={h:{"root":"example.com","shared_zone":False} for h in json.loads(raw)["hosts"]}
            return json.dumps({"value":rows,"counts":{}}).encode()
        with patch("discovery_cursor_artifact.native",side_effect=answer) as native:
            rows=reg.registration_psl(hosts)
        self.assertEqual(len(rows),300)
        self.assertEqual(native.call_count,2)
        self.assertLessEqual(max(len(c.kwargs["raw"]) for c in native.call_args_list),reg.PSL_BATCH_BYTES)
        with patch("discovery_cursor_artifact.native",return_value=b'{"value":{},"counts":{}}'):
            with self.assertRaisesRegex(ValueError,"inventory"):
                reg.registration_psl(["example.com"])
        with patch("discovery_cursor_artifact.native",return_value=b'{"value":{"example.com":{"root":"example.com","shared_zone":1}},"counts":{}}'):
            with self.assertRaisesRegex(ValueError,"row"):
                reg.registration_psl(["example.com"])

    def test_unavailable_psl_fails_closed_and_empty_batch_never_runs(self):
        with patch("discovery_cursor_artifact.native",side_effect=ValueError("unavailable")) as native:
            self.assertEqual(reg.batch(["example.com"])["example.com"]["reason"],"icann_psl_unavailable")
            self.assertEqual(reg.check("example.com")["reason"],"registrable_lookup_error")
            self.assertEqual(reg.batch([]),{})
            self.assertEqual(native.call_count,2)

    def test_parking_flag_and_review_share_native_worker(self):
        hosts=["a.example.com","b.example.com"]
        psl={h:{"root":"example.com","shared_zone":False} for h in hosts}
        with patch.object(reg,"registration_psl",return_value=psl) as lookup, \
             patch("discovery_cursor_artifact.native",side_effect=[
                 b'{"value":{"a.example.com":{"status":"inconclusive"}},"counts":{}}',
                 b'{"value":{},"counts":{}}']) as native:
            self.assertEqual(reg.check(hosts[0],require_registry=True)["status"],"inconclusive")
            self.assertTrue(json.loads(native.call_args_list[0].kwargs["raw"])["require_registry"])
            reg.review(hosts)
            self.assertEqual(native.call_args_list[1].args,("vpn-evidence","registration","review"))
            self.assertEqual(len(json.loads(native.call_args_list[1].kwargs["raw"])["targets"]),2)
        self.assertEqual(lookup.call_count,2)

if __name__=="__main__":
    unittest.main()
