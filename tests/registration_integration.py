"""Read-only integration with the production-pinned DNS and ICANN PSL libraries."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, MagicMock
import sys
import time

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rrset
import check_domain_registration as reg


class RealRegistrationLibraries(unittest.TestCase):
    def test_icann_psl_not_private_and_wildcard_exception(self):
        self.assertEqual(reg.registrable("one.two.example.co.uk"),"example.co.uk")
        self.assertEqual(reg.registrable("tenant.github.io"),"github.io")
        self.assertEqual(reg.registrable("a.www.ck"),"www.ck")
        self.assertIsNone(reg.registrable("co.uk"))
        self.assertIsNone(reg.registrable("name.ru"))

    def test_real_dns_wire_format(self):
        for kind in ("absent","delegated","inconclusive","wrong_soa","wrong_referral","truncated"):
            with self.subTest(kind=kind):
                resolver=MagicMock()
                resolver.resolve.side_effect=[
                    [dns.rrset.from_text("com.",60,"IN","NS","ns1.example.net.")[0],
                     dns.rrset.from_text("com.",60,"IN","NS","ns2.example.net.")[0]],
                    ["1.1.1.1"],["8.8.8.8"]]
                def reply(query,addr,timeout):
                    self.assertFalse(query.flags & dns.flags.RD)
                    msg=dns.message.make_response(query)
                    if kind in ("absent","wrong_soa"):
                        msg.flags|=dns.flags.AA
                        msg.set_rcode(dns.rcode.NXDOMAIN)
                        msg.authority.append(dns.rrset.from_text(
                            "com." if kind=="absent" else "example.com.",60,"IN","SOA",
                            "ns1.example.net. admin.example.net. 1 2 3 4 5"))
                    elif kind in ("delegated","wrong_referral"):
                        msg.authority.append(dns.rrset.from_text(
                            "example.com." if kind=="delegated" else "other.com.",60,"IN","NS","ns.example.com."))
                    elif kind=="truncated":
                        msg.flags|=dns.flags.TC
                    else:
                        msg.set_rcode(dns.rcode.SERVFAIL)
                    return dns.message.from_wire(msg.to_wire())
                with patch("dns.resolver.Resolver",return_value=resolver), \
                     patch("dns.query.udp",side_effect=reply),patch("dns.query.tcp",side_effect=reply):
                    out=reg.parent_dns("example.com")
                expected=kind if kind in ("absent","delegated") else "inconclusive"
                self.assertEqual(out["status"],expected)

    def test_real_psl_and_cli_dedup_benchmark(self):
        hosts=[f"sub{i}.example.co.uk" for i in range(5)]
        # Identical deterministic transport delay; no live registry probing.
        def transport(url):
            time.sleep(.04)
            return 404,{"errorCode":404}
        original_psl=reg.icann_psl
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"hosts.txt"
            path.write_text("\n".join(hosts)+"\n")
            for args,stdin in ((["--batch","--input",str(path)],""),(["--batch"],path.read_text())):
                with patch.object(reg,"_next_request",{}), \
                     patch.object(reg,"icann_psl",wraps=original_psl) as psl, \
                     patch.object(reg,"bootstrap",return_value={"uk":["https://rdap.example.net/"]}) as boot, \
                     patch.object(reg,"parent_dns",return_value={"status":"absent"}) as dns_probe, \
                     patch.object(reg,"read_https",side_effect=transport) as rdap, \
                     patch.object(sys,"argv",["check_domain_registration.py",*args]), \
                     patch.object(sys,"stdin",io.StringIO(stdin)),contextlib.redirect_stdout(io.StringIO()) as out:
                    started=time.monotonic()
                    reg.main()
                    elapsed=time.monotonic()-started
                values=json.loads(out.getvalue())
                self.assertEqual(set(values),set(hosts))
                self.assertTrue(all(x["status"]=="unregistered" and x["registrable_domain"]=="example.co.uk" for x in values.values()))
                for call in (psl,boot,dns_probe,rdap):
                    call.assert_called_once()
                print("BATCH_FIXTURE",json.dumps({"hosts":5,"unique_roots":1,"rdap_requests":1,"seconds":round(elapsed,4)}))

if __name__=="__main__":
    unittest.main(verbosity=2)
