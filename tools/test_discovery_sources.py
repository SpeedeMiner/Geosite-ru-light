import unittest
from unittest.mock import patch
from discovery_sources import parse_dns_answers, document_hosts, valid_etag
from discover_corporate_domains import normalize_domain, checked_url, official_metadata, discover

class DiscoverySourceTests(unittest.TestCase):
    def test_exact_owner_and_svcb_target(self):
        answers = "seed.ru. 60 IN HTTPS 1 api.example.net. alpn=h2\n" \
                  "other.ru. 60 IN HTTPS 1 bad.example.net.\n" \
                  "seed.ru. 60 IN HTTPS 1 . alpn=h2\n"
        self.assertEqual(parse_dns_answers(answers, "seed.ru", "HTTPS", normalize_domain),
                         ["api.example.net"])
        self.assertEqual(parse_dns_answers("seed.ru. 30 IN CNAME edge.example.net.",
                                           "seed.ru", "CNAME", normalize_domain),
                         ["edge.example.net"])
        self.assertEqual(parse_dns_answers("seed.ru. 30 IN SVCB 0 svc.example.net.",
                                           "seed.ru", "SVCB", normalize_domain),
                         ["svc.example.net"])

    def test_documents_and_etag(self):
        body = b'[{"target":{"namespace":"web","site":"https://api.example.net"}},' \
               b'{"target":{"namespace":"web","site":"https://127.0.0.1/"}},' \
               b'{"target":{"namespace":"web","site":"https://user@host.example.net/"}}]'
        self.assertEqual(document_hosts(body, "ASSETLINKS", "https://seed.ru/", checked_url),
                         ["api.example.net"])
        self.assertFalse(valid_etag('"bad\r\nInjected: value"'))
        cache = {"seed.ru/.well-known/assetlinks.json": {"etag":'"v1"', "hosts":["api.example.net"]}}
        with patch("discover_corporate_domains.dns_dependencies", return_value=([], [])), \
             patch("discover_corporate_domains._probe_hop", side_effect=[
                 ([], {"status":"304"}, b"", None),
                 ([], {"status":"404"}, b"", None)]) as probe:
            rows, warnings, updates = official_metadata("seed.ru", 1, cache)
        self.assertEqual(rows[0][:2], ("api.example.net", "ASSETLINKS"))
        self.assertEqual(probe.call_args_list[0].kwargs["etag"], '"v1"')
        self.assertFalse(warnings)
        self.assertIsNone(updates["seed.ru/manifest.json"])

    def test_rotation_even_if_inventory_overlaps_discovery(self):
        inventory = [f"i{i:02d}.example.net" for i in range(13)]
        state = {}
        seen = set()
        for _ in range(3):
            rows, _, _, _ = discover([("X","seed.ru")], [], {}, 1, 6, 5,
                probe=lambda *_: ([inventory[-1]], {}, b""),
                resolver=lambda _: ["8.8.8.8"], inventory=inventory,
                max_inventory_dns=5, discovery_state=state)
            seen.update(row["domain"] for row in rows if "EXTERNAL_INVENTORY" in row["signals"])
        self.assertEqual(seen, set(inventory))
        cursor = state["inventory_cursor"]
        discover([("X","seed.ru")], [], {}, 1, 6, 5,
            probe=lambda *_: ([], {}, b""), resolver=lambda _: [],
            inventory=inventory, max_inventory_dns=5, discovery_state=state, advance_inventory=False)
        self.assertEqual(state["inventory_cursor"], cursor)

if __name__ == "__main__":
    unittest.main()
