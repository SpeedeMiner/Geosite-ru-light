"""Smoke test confirming publish_geosite_release.sh delegates directly to Go.

Full privilege-boundary tests now live in tools/geosite-delta/publish_release_test.go.
"""
from pathlib import Path
import unittest


SCRIPT = Path(__file__).with_name("publish_geosite_release.sh").resolve()


class PublishBoundarySmokeTest(unittest.TestCase):
    def test_origin_publisher_delegates_journal_checks_to_go_without_cdn_purge(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("purge.jsdelivr.net", source)
        self.assertNotIn("cdn.jsdelivr.net", source)
        self.assertNotIn("promotion_transaction_journal.py", source)
        self.assertIn("journal-release authorize-publication", source)
        self.assertIn("journal-release recovery-check", source)
        self.assertIn("raw.githubusercontent.com", source)


if __name__ == "__main__":
    unittest.main()
