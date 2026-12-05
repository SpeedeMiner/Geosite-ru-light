import hashlib
from pathlib import Path
import tempfile
import unittest
from verify_geosite_distribution import manifest, verify_channel, CDN_RETRIES, RELEASE_RETRIES
from routing_assertions import CATEGORIES

class DeliveryTests(unittest.TestCase):
    def test_manifest_contract(self):
        names = {"geosite_RU.dat", "geosite_RU.dat.sha256sum", "geosite_RU_categories.txt",
                 "geosite_RU_hydra_appended_categories.txt", "geosite_RU_new_sources.txt",
                 "geosite_srs.sha256sum", "geosite_mrs.sha256sum"}
        names.update(f"geosite_{category}.{ext}" for category in CATEGORIES for ext in ("srs", "mrs"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "manifest"
            path.write_text("".join("a" * 64 + "  " + name + "\n" for name in sorted(names)))
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(set(manifest(path, digest)), names)
            with self.assertRaises(ValueError):
                manifest(path, "b" * 64)
            path.write_text(path.read_text().replace("geosite_RU.dat\n", "../outside\n"))
            with self.assertRaises(ValueError):
                manifest(path, hashlib.sha256(path.read_bytes()).hexdigest())

    def test_cdn_retry_window_and_only_pending_assets(self):
        current = [0]
        attempts = {"fresh": [], "stale": [], "bad": []}
        def clock():
            return current[0]
        def sleep(seconds):
            current[0] += seconds
        def check(item):
            url, _ = item
            attempts[url].append(clock())
            return url == "fresh" or (url == "stale" and clock() >= 315)
        jobs = [(url, "digest") for url in attempts]
        self.assertEqual(verify_channel(jobs, CDN_RETRIES, check=check, clock=clock, sleep=sleep), ["bad"])
        self.assertEqual(attempts["fresh"], [0])
        self.assertEqual(attempts["stale"], [0, 15, 45, 105, 195, 315])
        self.assertEqual(attempts["bad"], list(CDN_RETRIES))
        self.assertGreaterEqual(CDN_RETRIES[-1], 300)
        self.assertLessEqual(CDN_RETRIES[-1], 600)
        self.assertLess(RELEASE_RETRIES[-1], CDN_RETRIES[-1])

    def test_all_good_does_not_sleep(self):
        def no_sleep(_):
            self.fail("unnecessary sleep after complete delivery")
        self.assertEqual(verify_channel([("ok", "digest")], CDN_RETRIES,
                         check=lambda item: True, sleep=no_sleep), [])
