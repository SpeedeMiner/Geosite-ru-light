import unittest
from audit_domain_parking import alias_candidate, allowed_url, page_signals, public, recommendation, unicode_host

class ParkingAuditTest(unittest.TestCase):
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

    def test_non_success_and_weak_signals(self):
        self.assertEqual(page_signals(b"this domain is for sale", {}, "https://example.com/", 403)[0], "WAF_OR_RESTRICTED")
        self.assertEqual(page_signals(b"Live", {}, "https://example.com/lander", 200)[0], "WEAK_SIGNAL")
        self.assertEqual(page_signals(b"", {}, "https://example.com/", 200)[0], "EMPTY_OR_NON_HTML")
        self.assertEqual(recommendation({"status": "TRANSFER_ERROR"}, []), "retain_or_recheck")
        self.assertEqual(recommendation({"status": "PARKING_SIGNAL"}, [{"source":"release","category":"RU","rule":"domain:example.com"}]), "check_subdomains_and_owner")

    def test_network_boundary(self):
        for url in ("http://example.com", "https://localhost", "https://test.ru",
                    "https://user@example.com", "https://example.com:8443"):
            with self.assertRaises(ValueError):
                allowed_url(url)
        self.assertFalse(public("127.0.0.1"))
        self.assertFalse(public("169.254.169.254"))
        self.assertFalse(public("::ffff:127.0.0.1"))
        self.assertTrue(public("1.1.1.1"))

if __name__ == "__main__":
    unittest.main()
