import unittest
from unittest.mock import patch
from audit_domain_parking import (alias_candidate, page_signals,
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

    @patch("audit_domain_parking.audit_native")
    def test_native_dns_adapter(self, native):
        evidence = [{"type":"A", "exit":0, "output":"example.com. 60 IN A 1.1.1.1"}]
        native.return_value = {"ips":["1.1.1.1"], "evidence":evidence}
        self.assertEqual(dns("example.com", retry_ipv4=True), (["1.1.1.1"], evidence))
        native.assert_called_once_with("dns", host="example.com", retry=True)

    @patch("audit_domain_parking.audit_native")
    def test_native_probe_and_followup_adapters(self, native):
        from audit_parking_followup import examine
        host = "xn--90aifd0az.shop"
        native.return_value = {"domain":host, "status":"EXPIRED_SIGNAL", "confirmed_parked":False}
        previous = {"domain":host, "status":"TLS_ERROR"}
        self.assertEqual(probe(host, retry_ipv4=True, diagnostic_http=True, previous_https=previous), native.return_value)
        native.assert_called_once_with("probe", host=host, retry=True, diagnostic=True, previous=previous)
        with patch("audit_parking_followup.audit_native", return_value=native.return_value) as followup:
            self.assertEqual(examine(host), native.return_value)
            followup.assert_called_once_with("examine", host=host)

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

    def test_default_hosting_never_confirmed(self):
        from parking_fingerprints import confirmed_parked
        _,_,signals=page_signals(b"Welcome to nginx",{},"https://metricreport.ispsystem.net/",200)
        dns_signals=dns_parking_signals(["104.219.250.37"],[{"output":"example.com. 900 IN NS ns1.expired.reg.ru."}])
        self.assertFalse(confirmed_parked(signals+dns_signals))
        _,_,signals=page_signals("Срок регистрации домена истёк".encode("koi8-r"),{"content-type":"text/html; charset=koi8-r"},"https://example.com/",200)
        self.assertTrue(confirmed_parked(signals+dns_signals))


if __name__ == "__main__":
    unittest.main()
