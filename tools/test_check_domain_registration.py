import unittest
from unittest.mock import patch,MagicMock
import sys
from types import ModuleType,SimpleNamespace
import check_domain_registration as reg

class ParentDNSTest(unittest.TestCase):
    def exercise(self,kind):
        dns=ModuleType("dns")
        dns.__path__=[]
        for name in ("flags","message","query","rcode","rdatatype","resolver","name"):
            setattr(dns,name,ModuleType("dns."+name))
        dns.flags.RD=256
        dns.flags.AA=1024
        dns.flags.TC=512
        dns.rcode.NOERROR=0
        dns.rcode.NXDOMAIN=3
        dns.rcode.SERVFAIL=2
        dns.rcode.to_text=lambda code:{0:"NOERROR",3:"NXDOMAIN",2:"SERVFAIL"}[code]
        dns.rdatatype.NS=2
        dns.rdatatype.SOA=6
        dns.name.from_text=lambda name:name.rstrip(".")+"."
        dns.message.make_query=lambda *a:SimpleNamespace(flags=dns.flags.RD)
        resolver=MagicMock()
        resolver.resolve.side_effect=[
            [SimpleNamespace(target="ns1.example.net."),SimpleNamespace(target="ns2.example.net.")],
            ["1.1.1.1"],["8.8.8.8"]]
        dns.resolver.Resolver=MagicMock(return_value=resolver)
        class RR(list):
            def __init__(self,name,rdtype):
                super().__init__(["record"])
                self.name=name
                self.rdtype=rdtype
        def reply(query,addr,timeout):
            result=SimpleNamespace(flags=0,authority=[],answer=[],rcode=lambda:0)
            if kind=="absent":
                result.flags|=dns.flags.AA
                result.rcode=lambda:3
                result.authority.append(RR("com.",dns.rdatatype.SOA))
            elif kind=="delegated":
                result.authority.append(RR("example.com.",dns.rdatatype.NS))
            else:
                result.rcode=lambda:2
            return result
        dns.query.udp=MagicMock(side_effect=reply)
        modules={"dns":dns,**{"dns."+name:getattr(dns,name) for name in ("flags","message","query","rcode","rdatatype","resolver","name")}}
        with patch.dict(sys.modules,modules):
            result=reg.parent_dns("example.com")
        self.assertEqual(result["status"],kind)
        self.assertEqual(dns.query.udp.call_count,1 if kind=="delegated" else 2)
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
