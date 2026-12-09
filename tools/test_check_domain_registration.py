import unittest
from unittest.mock import patch,MagicMock
import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import check_domain_registration as reg

class ParentDNSTest(unittest.TestCase):
    def exercise(self,kind):
        import dns.resolver
        resolver=MagicMock()
        resolver.resolve.side_effect=[
            [MagicMock(target="ns1.example.net."),MagicMock(target="ns2.example.net.")],
            ["1.1.1.1"],["8.8.8.8"]]
        def reply(query,addr,timeout):
            result=dns.message.make_response(query)
            if kind=="absent":
                result.flags|=dns.flags.AA
                result.set_rcode(dns.rcode.NXDOMAIN)
                result.authority.append(dns.rrset.from_text("com.",60,"IN","SOA","ns1.example.net. admin.example.net. 1 2 3 4 5"))
            elif kind=="delegated":
                result.authority.append(dns.rrset.from_text("example.com.",60,"IN","NS","ns.example.com."))
            else:
                result.set_rcode(dns.rcode.SERVFAIL)
            return result
        with patch("dns.resolver.Resolver",return_value=resolver),patch("dns.query.udp",side_effect=reply) as udp:
            result=reg.parent_dns("example.com")
        self.assertEqual(result["status"],kind)
        self.assertEqual(udp.call_count,1 if kind=="delegated" else 2)
        return result
    def test_absent(self):
        self.assertEqual(len(self.exercise("absent")["answers"]),2)
    def test_delegated(self):
        self.assertTrue(self.exercise("delegated")["answers"][0]["ns_referral"])
    def test_inconclusive(self):
        self.exercise("inconclusive")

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
