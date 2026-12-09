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


    def test_full_delivery_counts_only_after_every_download_matches(self):
        from unittest.mock import patch
        from verify_geosite_distribution import verify_distribution
        names = {"geosite_RU.dat", "geosite_RU.dat.sha256sum", "geosite_RU_categories.txt",
                 "geosite_RU_hydra_appended_categories.txt", "geosite_RU_new_sources.txt",
                 "geosite_srs.sha256sum", "geosite_mrs.sha256sum"}
        names.update(f"geosite_{category}.{ext}" for category in CATEGORIES for ext in ("srs", "mrs"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            seal = root / "seal"
            seal.write_text("".join("a"*64 + "  " + name + "\n" for name in sorted(names)))
            expected = hashlib.sha256(seal.read_bytes()).hexdigest()
            with patch("verify_geosite_distribution.verify_channel", return_value=[]) as verify:
                self.assertEqual(verify_distribution(seal, expected, "fixture/repo", root/"summary"),
                                 {"release":43,"cdn":38})
                self.assertEqual(sorted(len(c.args[0]) for c in verify.call_args_list), [38,43])
            with patch("verify_geosite_distribution.verify_channel",
                       side_effect=lambda jobs, *a, **kw: [jobs[0][0]] if len(jobs)==38 else []):
                with self.assertRaises(SystemExit):
                    verify_distribution(seal, expected, "fixture/repo", root/"summary")
            self.assertIn("80/81", (root/"summary").read_text())

    def test_purge_only_initially_failed_then_verify_again(self):
        from unittest.mock import patch
        from verify_geosite_distribution import purge_pending_cdn
        prefix="https://cdn.jsdelivr.net/gh/fixture/repo@release/"
        entries={"geosite_RU.dat":"a"*64,"geosite_APPLE.srs":"b"*64}
        jobs=[(prefix+n,h) for n,h in entries.items()]
        stale=jobs[1]
        attempts=[]
        purged=[]
        def check(item):
            attempts.append(item)
            return item!=stale or item in purged
        def repair(pending):
            self.assertEqual(pending,(stale,))
            with patch("verify_geosite_distribution.subprocess.run") as call:
                purge_pending_cdn("fixture/repo",entries,pending)
                self.assertEqual(call.call_count,1)
                self.assertEqual(call.call_args.args[0][-1],
                    "https://purge.jsdelivr.net/gh/fixture/repo@release/geosite_APPLE.srs")
            purged.extend(pending)
        self.assertEqual(verify_channel(jobs,(0,1),check=check,sleep=lambda _:None,
                                        on_first_pending=repair),[])
        self.assertEqual(attempts.count(jobs[0]),1)
        self.assertEqual(attempts.count(stale),2)
        self.assertEqual(purged,[stale])

    def test_purge_rejects_unknown_url_duplicate_or_wrong_digest(self):
        from unittest.mock import patch
        from verify_geosite_distribution import purge_pending_cdn
        url="https://cdn.jsdelivr.net/gh/fixture/repo@release/geosite_RU.dat"
        entries={"geosite_RU.dat":"a"*64}
        row=(url,"a"*64)
        for pending in ((row,row),((url,"b"*64),),
                        (("https://example.net/geosite_RU.dat","a"*64),)):
            with self.subTest(pending=pending),patch("verify_geosite_distribution.subprocess.run") as call:
                with self.assertRaisesRegex(ValueError,"outside sealed"):
                    purge_pending_cdn("fixture/repo",entries,pending)
                call.assert_not_called()

    def test_purge_success_cannot_replace_byte_verification(self):
        repaired=[]
        jobs=[("stale","digest")]
        self.assertEqual(verify_channel(jobs,(0,1,2),check=lambda _:False,
                                        sleep=lambda _:None,on_first_pending=repaired.append),["stale"])
        self.assertEqual(repaired,[tuple(jobs)])
