import unittest
import subprocess
from unittest.mock import patch
from types import SimpleNamespace
from audit_domain_parking import (alias_candidate, allowed_url, page_signals, public,
                                  recommendation, unicode_host, dns_parking_signals,
                                  source_candidate, source_rule_host, deprecated_icq_section, dns, probe)

class ParkingAuditTest(unittest.TestCase):
    def test_go_published_inventory_matches_legacy(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from audit_domain_parking import inventory, main
        from locked_geosite_inputs import locked_cli
        from test_build_geosite_srs import site, legacy_parse_dat

        decoder = locked_cli()[1]
        # Nonalphabetic wire order, mixed match types, shared hosts, IDN and compact roots.
        fixture = (site("RU", [(2, "ru", b""), (2, "example.org", b""),
                               (3, "example.org", b""), (3, "bücher.example", b"")])
                   + site("BLOCK", [(3, "example.org", b"")])
                   + b"".join(site(f"TEST-{i}", [(3, "example.org", b"")])
                              for i in range(16)))
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            dat = root / "rolling.dat"
            dat.write_bytes(fixture)
            with patch("audit_domain_parking.parse_dat", side_effect=lambda path, **_: legacy_parse_dat(path)):
                expected = inventory(dat)
            self.assertEqual(expected, inventory(dat, dat_decoder=decoder))
            targets, skipped, cats = inventory(dat, dat_decoder=decoder)
            self.assertEqual(len(cats), 18)
            self.assertIn("xn--bcher-kva.example", targets)
            self.assertTrue(any(row["domain"] == "ru" for row in skipped))
            self.assertEqual(sum(r["source"] == "release" for r in targets["example.org"]), 19)
            for bad, binary in ((fixture[:-1], decoder), (fixture, root / "missing")):
                dat.write_bytes(bad)
                output = root / "no-output"
                with patch("sys.argv", ["audit", str(dat), str(output), "--dat-decoder", str(binary)]), \
                     patch("audit_domain_parking.probe") as probe:
                    with self.assertRaises((ValueError, OSError)):
                        main()
                    probe.assert_not_called()
                    self.assertFalse(output.exists())

    def test_unicode_and_aliases(self):
        self.assertEqual(unicode_host("xn--80aqcf7a6do.com"), "айсикью.com")
        self.assertTrue(alias_candidate("api.icq.com"))
        self.assertTrue(alias_candidate("xn----7sbaba0dc6cdn7cxcj.com"))
        self.assertFalse(alias_candidate("example.com"))

    def test_expired_and_shutdown(self):
        for html, want in [
            ("<title>Домен</title><p>Срок регистрации домена истек</p>", "EXPIRED_SIGNAL"),
            ("<p>Сервис завершил работу. Продолжайте общаться в VK Мессенджере</p>", "SERVICE_CLOSED_SIGNAL"),
            ("<p>This domain is for sale</p>", "PARKING_SIGNAL"),
            ("<script>this domain is for sale</script><p>Live</p>", "RESPONDED"),
        ]:
            self.assertEqual(page_signals(html.encode(), {}, "https://example.com/", 200)[0], want)

    def test_reg_ru_exact_expiry_notice(self):
        html = ("<h1>Срок регистрации домена истек.</h1>"
                "<p>Требуется продление, чтобы возобновить<br>работу домена и&nbsp;его сервисов.</p>")
        status, _, markers = page_signals(html.encode(), {}, "https://xn--90aifd0az.shop/", 200)
        self.assertEqual(status, "EXPIRED_SIGNAL")
        self.assertEqual(markers[0]["id"], "expired_ru")
        status, _, _ = page_signals(html.encode("cp1251"), {"content-type": "text/html; charset=windows-1251"},
                                    "https://xn--90aifd0az.shop/", 200)
        self.assertEqual(status, "EXPIRED_SIGNAL")

    @patch("audit_domain_parking.subprocess", wraps=subprocess)
    def test_followup_ipv4_resolver_fallback(self, mocked):
        mocked.TimeoutExpired = subprocess.TimeoutExpired
        run = mocked.run
        run.side_effect = [SimpleNamespace(stdout="", returncode=0),
                           SimpleNamespace(stdout="example.com. 60 IN AAAA 2606:4700::1", returncode=0),
                           SimpleNamespace(stdout="", returncode=0),
                           SimpleNamespace(stdout="", returncode=0),
                           SimpleNamespace(stdout="example.com. 60 IN A 1.1.1.1", returncode=0)]
        ips, evidence = dns("example.com", retry_ipv4=True)
        self.assertEqual(ips, ["1.1.1.1", "2606:4700::1"])
        self.assertEqual(evidence[-1]["resolver"], "1.1.1.1")
        self.assertIn("+tcp", run.call_args.args[0])

    @patch("audit_domain_parking.subprocess", wraps=subprocess)
    def test_failed_ns_retries_exact_type(self,mocked):
        mocked.TimeoutExpired = subprocess.TimeoutExpired
        run = mocked.run
        host="xn--90aifd0az.shop"
        run.side_effect=[
            SimpleNamespace(stdout="",returncode=9),SimpleNamespace(stdout="",returncode=9),
            SimpleNamespace(stdout="",returncode=9),SimpleNamespace(stdout="",returncode=9),
            SimpleNamespace(stdout=host+". 60 IN A 1.1.1.1",returncode=0),
            SimpleNamespace(stdout=";; status: NOERROR\n"+host+". 60 IN NS ns1.expired.reg.ru.\n"+host+". 60 IN NS ns2.expired.reg.ru.",returncode=0)]
        ips,evidence=dns(host,retry_ipv4=True)
        self.assertEqual(ips,["1.1.1.1"])
        self.assertEqual(run.call_args.args[0][-1],"NS")
        self.assertIn("registrar_parking_dns",{m["id"] for m in dns_parking_signals(ips,evidence,host=host)})
        self.assertEqual(dns_parking_signals(ips,evidence,host="other.example.net"),[])

    @patch("audit_domain_parking.subprocess", wraps=subprocess)
    def test_reviewed_expiry_dns_https_fallback(self, mocked):
        mocked.TimeoutExpired = subprocess.TimeoutExpired
        run = mocked.run
        import json
        host="xn--90aifd0az.shop"
        failure=SimpleNamespace(stdout="",returncode=9)
        def response(kind, records):
            return SimpleNamespace(returncode=0,stdout=json.dumps({"Status":0,"TC":False,
                "Question":[{"name":host+".","type":kind}],"Answer":records})+"\n200")
        def record(owner,kind,value):
            return {"name":owner,"type":kind,"data":value,"TTL":120}
        run.side_effect=[failure]*8+[
            SimpleNamespace(stdout="{}\n302",returncode=0),
            response(1,[record(host+".",1,"8.8.8.8"),record("unrelated.example.net.",1,"1.1.1.1")]),
            response(2,[record(host+".",2,"ns1.expired.reg.ru."),record(host+".",2,"ns2.expired.reg.ru.")])]
        ips,rows=dns(host,retry_ipv4=True)
        self.assertEqual(ips,["8.8.8.8"])
        self.assertEqual([r["transport"] for r in rows[-3:]],["https"]*3)
        self.assertEqual(rows[-3]["exit"],9)
        self.assertIn("registrar_parking_dns",{m["id"] for m in dns_parking_signals(ips,rows,host=host)})
        for call in run.call_args_list[-3:]:
            args=call.args[0]
            self.assertIn("--resolve",args)
            self.assertIn("--noproxy",args)
            self.assertNotIn("-k",args)
            self.assertNotIn("--location",args)

    def test_doh_requires_exact_question_public_and_untruncated(self):
        from audit_domain_parking import doh_answer
        import copy,json
        host="xn--90aifd0az.shop"
        base={"Status":0,"TC":False,"Question":[{"name":host+".","type":1}],
              "Answer":[{"name":host+".","type":1,"data":"8.8.8.8","TTL":120}]}
        def parse(row):
            return doh_answer(json.dumps(row),host,"A")
        self.assertIn(host+". 120 IN A 8.8.8.8",parse(base))
        for change in ({"Status":2},{"TC":True},{"Question":[{"name":"other.example.net.","type":1}]},
                       {"Answer":[dict(base["Answer"][0],data="127.0.0.1")]},
                       {"Answer":[dict(base["Answer"][0],TTL=-1)]}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                parse(dict(base,**change))
        self.assertEqual(parse(dict(base,Status=3,Answer=[])),";; status: NXDOMAIN\n")
        self.assertEqual(parse(dict(base,Answer=[dict(base["Answer"][0],name="other.example.net.")])),";; status: NOERROR\n")
        alias=copy.deepcopy(base)
        alias["Answer"]=[dict(base["Answer"][0],name="alias.example.net."),
                         dict(base["Answer"][0],type=5,data="alias.example.net.")]
        self.assertIn("alias.example.net. 120 IN A 8.8.8.8",parse(alias))

    @patch("audit_domain_parking.subprocess", wraps=subprocess)
    def test_doh_does_not_override_negative_or_expand_scope(self,mocked):
        mocked.TimeoutExpired = subprocess.TimeoutExpired
        run = mocked.run
        failure=SimpleNamespace(stdout="",returncode=9)
        negative=SimpleNamespace(stdout=";; status: NXDOMAIN\n",returncode=0)
        run.side_effect=[negative]*4+[negative]*2
        self.assertEqual(dns("xn--90aifd0az.shop",retry_ipv4=True)[0],[])
        self.assertEqual(run.call_count,6)
        run.reset_mock();run.side_effect=[failure]*8
        self.assertEqual(dns("not-reviewed.example.net",retry_ipv4=True)[0],[])
        self.assertEqual(run.call_count,8)

    @patch("audit_domain_parking.get_one")
    @patch("audit_domain_parking.dns")
    def test_http_evidence_separate_and_no_redirect(self, resolve, fetch):
        resolve.return_value = (["1.1.1.1"], [])
        fetch.return_value = ({"url": "http://example.com/", "http": 200, "curl_exit": 0,
                               "headers": {}}, "Срок регистрации домена истёк".encode())
        row = probe("example.com", diagnostic_http=True, retry_ipv4=True)
        self.assertEqual(row["status"], "EXPIRED_SIGNAL")
        self.assertTrue(row["diagnostic_only"])
        self.assertFalse(row["authenticated_transport"])
        fetch.return_value = ({"url": "http://example.com/", "http": 302, "curl_exit": 0,
                               "headers": {"location": "http://other.example/"}}, b"")
        fetch.reset_mock()
        row = probe("example.com", diagnostic_http=True)
        self.assertEqual(row["status"], "HTTP_REDIRECT")
        fetch.assert_called_once()
        self.assertEqual(allowed_url("http://example.com/", scheme="http"), "example.com")
        with self.assertRaises(ValueError):
            allowed_url("http://example.com/")

    def test_same_pass_dns_reuse_is_bounded_and_diagnostic_only(self):
        from audit_domain_parking import diagnostic_dns_reuse
        from datetime import datetime,timezone,timedelta
        from copy import deepcopy
        now=datetime.now(timezone.utc);host="xn--90aifd0az.shop"
        previous=dict(domain=host,status="TRANSFER_ERROR",checked_at=(now-timedelta(seconds=15)).isoformat(),
                      hops=[dict(url="https://"+host+"/",dns=[
                          dict(type="A",exit=0,output=";; status: NOERROR\n"+host+". 60 IN A 1.1.1.1")])])
        failure=[dict(type="A",exit=9,output="timeout")]
        self.assertEqual(diagnostic_dns_reuse(host,previous,failure,now=now)[0],["1.1.1.1"])
        for current in ([dict(type="A",exit=0,output=";; status: NXDOMAIN")],
                        [dict(type="A",exit=0,output=";; status: NOERROR")]):
            self.assertEqual(diagnostic_dns_reuse(host,previous,current,now=now)[0],[])
        for old in (dict(previous,checked_at=(now-timedelta(seconds=130)).isoformat()),
                    dict(previous,domain="other.example.net"),dict(previous,status="RESPONDED")):
            self.assertEqual(diagnostic_dns_reuse(host,old,failure,now=now)[0],[])
        old=deepcopy(previous);old["hops"][0]["dns"][0]["output"]=old["hops"][0]["dns"][0]["output"].replace("1.1.1.1","127.0.0.1")
        self.assertEqual(diagnostic_dns_reuse(host,old,failure,now=now)[0],[])
        with patch("audit_domain_parking.dns",return_value=([],failure)),patch("audit_domain_parking.get_one") as fetch:
            fetch.return_value=(dict(url="http://"+host+"/",http=200,curl_exit=0,headers={}),"Срок регистрации домена истёк".encode())
            result=probe(host,retry_ipv4=True,diagnostic_http=True,previous_https=previous)
            self.assertEqual(result["status"],"EXPIRED_SIGNAL")
            self.assertFalse(result["confirmed_parked"])
            self.assertIn("reused_same_pass_dns",result)
            fetch.reset_mock()
            result=probe(host,retry_ipv4=True,previous_https=previous)
            self.assertEqual(result["status"],"DNS_UNCONFIRMED")
            fetch.assert_not_called()

    def test_registry_retry_keeps_confirmation_strict(self):
        from audit_parking_followup import independent_registry
        from unittest.mock import Mock
        query = Mock(side_effect=[{"status": "inconclusive"}, {"status": "registered"}])
        sleep = Mock()
        result, attempts = independent_registry("example.com", query=query, services=lambda: {}, sleep=sleep)
        self.assertEqual(result["status"], "registered")
        self.assertEqual(len(attempts), 2)
        sleep.assert_called_once_with(2)
        for status in ("absent", "no_bootstrap"):
            query = Mock(return_value={"status": status})
            result, attempts = independent_registry("example.com", query=query, services=lambda: {}, sleep=Mock())
            self.assertEqual(result["status"], status)
            self.assertEqual(len(attempts), 1)
        query = Mock(return_value={"status": "inconclusive"})
        result, attempts = independent_registry("example.com", query=query, services=lambda: {}, sleep=Mock())
        self.assertEqual(result["status"], "inconclusive")
        self.assertEqual(len(attempts), 3)

    def test_authoritative_expiry_fallback_is_narrow_and_fail_closed(self):
        from audit_parking_followup import expiry_review
        import copy
        host = "xn--90aifd0az.shop"
        row = {"host": host, "dns": {host+" NS": {"exit":0,"answer": ";; status: NOERROR\n"+host+". 60 IN NS ns1.expired.reg.ru.\n"+host+". 60 IN NS ns2.expired.reg.ru."}},
               "https": {"status": "TRANSFER_ERROR"}, "www_https": {"status": "TRANSFER_ERROR"},
               "http_diagnostic": {"status": "EXPIRED_SIGNAL"}, "www_http_diagnostic": {"status": "EXPIRED_SIGNAL"},
               "independent_rdap": {"status": "inconclusive"},
               "parent_expiry_delegation": {"status": "expired_delegation", "matches": 2}}
        self.assertEqual(expiry_review(row), "authoritative_delegation_and_notice")
        for key, value in (("independent_rdap", {"status": "absent"}),
                           ("parent_expiry_delegation", {"status": "expired_delegation", "matches": 1}),
                           ("parent_expiry_delegation", {"status": "conflict", "matches": 2}),
                           ("www_http_diagnostic", {"status": "RESPONDED"}),
                           ("http_diagnostic", {"status": "RESPONDED"}),
                           ("https", {"status": "RESPONDED"}),
                           ("dns", {})):
            with self.subTest(key=key, value=value):
                changed = copy.deepcopy(row)
                changed[key] = value
                self.assertNotIn(expiry_review(changed), ("rdap_confirmed", "authoritative_delegation_and_notice"))
        self.assertEqual(expiry_review(dict(row, independent_rdap={"status": "registered"})), "rdap_confirmed")
        fallback=copy.deepcopy(row)
        fallback["ns_retry"]=[dict(exit=0,output=fallback["dns"][host+" NS"]["answer"])]
        fallback["dns"][host+" NS"]={"exit":9,"answer":""}
        self.assertEqual(expiry_review(fallback),"authoritative_delegation_and_notice")
        fallback["ns_retry"][0]["output"]=fallback["ns_retry"][0]["output"].replace(host,"other.example.net")
        self.assertEqual(expiry_review(fallback),"delegation_unconfirmed")
        # S05: one explicit notice and exact registrar NS suffice; network
        # errors or WAF on the other hostname are not proof of a live service.
        for missing in ("TRANSFER_ERROR", "DNS_UNCONFIRMED", "WAF_OR_RESTRICTED"):
            for key in ("http_diagnostic", "www_http_diagnostic"):
                changed = dict(row, **{key: {"status": missing}})
                self.assertEqual(expiry_review(changed), "authoritative_delegation_and_notice")
                self.assertEqual(expiry_review(dict(changed, independent_rdap={"status": "registered"})),
                                 "rdap_confirmed")
        no_notice = dict(row, http_diagnostic={"status": "TRANSFER_ERROR"},
                         www_http_diagnostic={"status": "WAF_OR_RESTRICTED"})
        self.assertEqual(expiry_review(no_notice), "registry_unconfirmed")
        self.assertEqual(expiry_review(dict(no_notice, independent_rdap={"status": "registered"})),
                         "registry_unconfirmed")
        self.assertEqual(expiry_review(dict(row, www_https={"status": "RESPONDED"})), "live_response")
        conflict = copy.deepcopy(row)
        conflict["ns_retry"] = [dict(exit=0, output=";; status: NOERROR\n"+host+". 60 IN NS ns1.example.net.")]
        self.assertEqual(expiry_review(conflict), "delegation_unconfirmed")

    def test_non_success_and_weak_signals(self):
        self.assertEqual(page_signals(b"this domain is for sale", {}, "https://example.com/", 403)[0], "WAF_OR_RESTRICTED")
        self.assertEqual(page_signals(b"Live", {}, "https://example.com/lander", 200)[0], "WEAK_SIGNAL")
        self.assertEqual(page_signals(b"", {}, "https://example.com/", 200)[0], "EMPTY_OR_NON_HTML")
        self.assertEqual(recommendation({"status": "TRANSFER_ERROR"}, []), "retain_or_recheck")
        self.assertEqual(recommendation({"status": "PARKING_SIGNAL"}, [{"source":"release","category":"RU","rule":"domain:example.com"}]), "check_subdomains_and_owner")

    def test_source_parking_and_dns_signals(self):
        self.assertEqual(source_rule_host("domain:api.showmyip.biz # note"), "api.showmyip.biz")
        self.assertEqual(source_rule_host("DOMAIN-SUFFIX,showmyip.biz,DIRECT"), "showmyip.biz")
        self.assertEqual(source_rule_host("full:кредит.fun"), "xn--d1abkf4ap.fun")
        self.assertEqual(source_rule_host("regexp:.*showmyip.biz"), "")
        self.assertTrue(source_candidate("api.showmyip.biz"))
        self.assertTrue(alias_candidate("ciciq.net"))
        self.assertTrue(alias_candidate("mirabilis.com"))
        self.assertEqual(source_rule_host("-"), "")
        self.assertEqual(deprecated_icq_section("## ICQ (deprecated)\nciciq.net\nicq.ru\nmirabilis.com # legacy\n## MAX\nmax.example\n"), {"ciciq.net", "mirabilis.com"})
        self.assertFalse(source_candidate("notshowmyip.biz"))
        signals = dns_parking_signals(["104.219.250.37"], [
            {"output": "foo.site. 900 IN NS ns1.expired.reg.ru."}])
        self.assertEqual({m["id"] for m in signals}, {"known_parking_ip", "registrar_parking_dns"})
        self.assertEqual(dns_parking_signals(["1.1.1.1"], []), [])

    def test_network_boundary(self):
        for url in ("http://example.com", "https://localhost", "https://test.ru",
                    "https://user@example.com", "https://example.com:8443"):
            with self.assertRaises(ValueError):
                allowed_url(url)
        self.assertFalse(public("127.0.0.1"))
        self.assertFalse(public("169.254.169.254"))
        self.assertFalse(public("::ffff:127.0.0.1"))
        self.assertTrue(public("1.1.1.1"))

    def test_default_hosting_never_confirmed(self):
        from parking_fingerprints import confirmed_parked
        _,_,signals=page_signals(b"Welcome to nginx",{},"https://metricreport.ispsystem.net/",200)
        dns_signals=dns_parking_signals(["104.219.250.37"],[{"output":"example.com. 900 IN NS ns1.expired.reg.ru."}])
        self.assertFalse(confirmed_parked(signals+dns_signals))
        _,_,signals=page_signals("Срок регистрации домена истёк".encode("koi8-r"),{"content-type":"text/html; charset=koi8-r"},"https://example.com/",200)
        self.assertTrue(confirmed_parked(signals+dns_signals))


if __name__ == "__main__":
    unittest.main()
