import hashlib
from pathlib import Path
import tempfile
import unittest
from verify_geosite_distribution import manifest, NAME, CDN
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
            entries = manifest(path, digest)
            self.assertEqual(list(entries), sorted(names))
            self.assertEqual(set(entries), names)
            self.assertTrue(all(NAME.fullmatch(name) for name in names))
            self.assertEqual(sum(bool(CDN.fullmatch(name)) for name in names), 38)
            with self.assertRaises(ValueError):
                manifest(path, "b" * 64)
            path.write_text(path.read_text().replace("geosite_RU.dat\n", "../outside\n"))
            with self.assertRaises(ValueError):
                manifest(path, hashlib.sha256(path.read_bytes()).hexdigest())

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

    def test_recovery_adapter_preserves_pinned_baseline(self):
        import json
        from unittest.mock import patch
        from verify_geosite_distribution import verify_distribution
        baseline = {"geosite_RU.dat": "a" * 64}
        with patch("verify_geosite_distribution.delivery_cli", return_value="/native/delta"), \
                patch("verify_geosite_distribution.subprocess.run") as run:
            run.return_value.returncode = 0
            self.assertEqual(verify_distribution("seal", "b"*64, "fixture/repo", "summary",
                                                 repair_cdn=True, repair_baseline=baseline),
                             {"release": 43, "cdn": 38})
            self.assertEqual(run.call_args.args[0][-2:], ["--repair-cdn", "--repair-baseline"])
            self.assertEqual(json.loads(run.call_args.kwargs["input"]), baseline)
            run.return_value.returncode = 1
            with self.assertRaises(SystemExit):
                verify_distribution("seal", "b"*64, "fixture/repo", "summary")

    def test_production_post_publish_uses_single_targeted_repair(self):
        root = Path(__file__).resolve().parent.parent
        workflow = (root / ".github/workflows/blank.yml").read_text()
        post = workflow.split("\n  post-publish:\n", 1)[1].split("\n  publication-check:", 1)[0]
        self.assertIn("needs.publish.result == 'success'", post)
        self.assertEqual(post.count(" delivery verify "), 1)
        self.assertIn('delivery verify dist/release-bundle.sha256sum "$BUNDLE_SHA" "$GITHUB_REPOSITORY" "$GITHUB_STEP_SUMMARY" --repair-cdn', post)
