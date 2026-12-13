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

    def test_proactive_repair_only_changed_initially_failed_cdn_assets(self):
        from unittest.mock import patch
        from verify_geosite_distribution import verify_distribution
        names = {"geosite_RU.dat", "geosite_RU.dat.sha256sum", "geosite_RU_categories.txt",
                 "geosite_RU_hydra_appended_categories.txt", "geosite_RU_new_sources.txt",
                 "geosite_srs.sha256sum", "geosite_mrs.sha256sum"}
        names.update(f"geosite_{category}.{ext}" for category in CATEGORIES for ext in ("srs", "mrs"))
        entries = dict.fromkeys(names, "a"*64)
        baseline = dict(entries, **{"geosite_RU.dat": "b"*64,
                                    "geosite_RU.mrs": "b"*64})
        prefix = "https://cdn.jsdelivr.net/gh/fixture/repo@release/"
        stale = (prefix+"geosite_RU.dat", "a"*64)
        unchanged = (prefix+"geosite_APPLE.srs", "a"*64)
        for unchanged_bad in (False, True):
            with self.subTest(unchanged_bad=unchanged_bad), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                seal = root/"seal"
                seal.write_text("".join(h+"  "+n+"\n" for n,h in sorted(entries.items())))
                expected = hashlib.sha256(seal.read_bytes()).hexdigest()
                repaired = []
                attempts = []

                def check(item):
                    attempts.append(item)
                    if item == stale:
                        return item in repaired
                    return not (unchanged_bad and item == unchanged)

                def purge(repo, selected_entries, pending):
                    self.assertEqual(repo, "fixture/repo")
                    self.assertEqual(set(selected_entries), {"geosite_RU.dat", "geosite_RU.mrs"})
                    self.assertEqual(pending, (stale,))
                    repaired.extend(pending)

                def channel(jobs, offsets, **kwargs):
                    now = [0]
                    def sleep(seconds):
                        now[0] += seconds
                    return verify_channel(jobs, offsets, check=check, clock=lambda: now[0],
                                          sleep=sleep, **kwargs)

                with patch("verify_geosite_distribution.verify_channel", side_effect=channel), \
                     patch("verify_geosite_distribution.purge_pending_cdn", side_effect=purge) as repair:
                    args = (seal, expected, "fixture/repo", root/"summary")
                    kwargs = dict(repair_cdn=True, repair_baseline=baseline)
                    if unchanged_bad:
                        with self.assertRaises(SystemExit):
                            verify_distribution(*args, **kwargs)
                        self.assertIn("80/81", (root/"summary").read_text())
                    else:
                        self.assertEqual(verify_distribution(*args, **kwargs), {"release":43,"cdn":38})
                        self.assertIn("81/81", (root/"summary").read_text())
                    repair.assert_called_once()
                self.assertEqual(repaired, [stale])
                self.assertEqual(attempts.count(stale), 2)
                self.assertEqual(attempts.count((prefix+"geosite_RU.mrs", "a"*64)), 1)
                self.assertEqual(attempts.count(unchanged), len(CDN_RETRIES) if unchanged_bad else 1)
                self.assertEqual(len(set(attempts)), 81)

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

    def test_diagnostics_report_expected_actual_and_failed_url(self):
        from contextlib import redirect_stdout
        import io
        from unittest.mock import patch
        from verify_geosite_distribution import verify
        url = "https://cdn.jsdelivr.net/gh/fixture/repo@release/geosite_BLOCK.srs"
        expected = "a" * 64
        data = b"stale asset"
        def download(args, **kwargs):
            Path(args[args.index("-o") + 1]).write_bytes(data)
        out = io.StringIO()
        with patch("verify_geosite_distribution.subprocess.run", side_effect=download), redirect_stdout(out):
            self.assertFalse(verify((url, expected)))
        self.assertIn(url, out.getvalue())
        self.assertIn("expected_sha256=" + expected, out.getvalue())
        self.assertIn("actual_sha256=" + hashlib.sha256(data).hexdigest(), out.getvalue())

    def test_download_failure_has_url_and_error(self):
        from contextlib import redirect_stdout
        import io
        import subprocess
        from unittest.mock import patch
        from verify_geosite_distribution import verify
        url = "https://cdn.jsdelivr.net/gh/fixture/repo@release/geosite_RU.dat"
        out = io.StringIO()
        with patch("verify_geosite_distribution.subprocess.run",
                   side_effect=subprocess.CalledProcessError(22, ["curl"])), redirect_stdout(out):
            self.assertFalse(verify((url, "a" * 64)))
        self.assertIn(url, out.getvalue())
        self.assertIn("curl_exit=22", out.getvalue())

    def test_cli_repair_only_trusted_production(self):
        from contextlib import redirect_stderr
        import io
        import os
        from unittest.mock import patch
        from verify_geosite_distribution import main
        env = dict(GITHUB_REF="refs/heads/main", GITHUB_EVENT_NAME="push",
                   BUNDLE_SHA="a"*64, GITHUB_REPOSITORY="fixture/repo",
                   GITHUB_STEP_SUMMARY="summary")
        with patch.dict(os.environ, env), patch("sys.argv", ["verify", "seal", "--repair-cdn"]), \
                patch("verify_geosite_distribution.verify_distribution") as run:
            main()
            self.assertTrue(run.call_args.kwargs["repair_cdn"])
            for ref, event in (("refs/heads/other", "push"), ("refs/heads/main", "pull_request")):
                with patch.dict(os.environ, {"GITHUB_REF": ref, "GITHUB_EVENT_NAME": event}), redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit):
                        main()
            self.assertEqual(run.call_count, 1)
        with patch.dict(os.environ, env), patch("sys.argv", ["verify", "seal"]), \
                patch("verify_geosite_distribution.verify_distribution") as run:
            main()
            self.assertFalse(run.call_args.kwargs["repair_cdn"])

    def test_production_post_publish_uses_single_targeted_repair(self):
        root = Path(__file__).resolve().parent.parent
        workflow = (root / ".github/workflows/blank.yml").read_text()
        post = workflow.split("\n  post-publish:\n", 1)[1].split("\n  publication-check:", 1)[0]
        self.assertIn("needs.publish.result == 'success'", post)
        self.assertEqual(post.count("verify_geosite_distribution.py"), 1)
        self.assertIn("dist/release-bundle.sha256sum --repair-cdn", post)
