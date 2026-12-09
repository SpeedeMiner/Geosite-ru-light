import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from check_bundle_identity import assets_match, identical, numbered_ready
from routing_assertions import CATEGORIES


class BundleIdentityTest(unittest.TestCase):
    def setUp(self):
        names = {"geosite_RU.dat", "geosite_RU.dat.sha256sum", "geosite_RU_categories.txt",
                 "geosite_RU_hydra_appended_categories.txt", "geosite_RU_new_sources.txt",
                 "geosite_srs.sha256sum", "geosite_mrs.sha256sum"}
        names.update(f"geosite_{c}.{ext}" for c in CATEGORIES for ext in ("srs", "mrs"))
        self.entries = dict.fromkeys(names, "a"*64)
        self.release = dict(tag_name="latest-optimized", draft=False, prerelease=False,
                            assets=[dict(name=n, digest="sha256:"+h) for n,h in self.entries.items()])
        self.calls = []
    def check(self, jobs, offsets, *, channel):
        self.calls.append((len(jobs), offsets, channel))
        return []
    def test_identical_bundle_and_both_channels(self):
        captured = StringIO()
        with redirect_stdout(captured):
            self.assertTrue(identical(self.entries,self.release,"owner/repo","a"*64,channel=self.check))
        self.assertIn("No-op delivery check: 81/81", captured.getvalue())
        self.assertEqual(self.calls,[(43,(0,),"GitHub Releases"),(38,(0,),"jsDelivr CDN")])
    def test_different_dat_or_format_never_skips(self):
        for name in ("geosite_RU.dat","geosite_RU.srs","geosite_RU.mrs","geosite_RU_new_sources.txt"):
            with self.subTest(name=name):
                changed=dict(self.entries,**{name:"b"*64})
                self.assertFalse(identical(changed,self.release,"owner/repo","a"*64,channel=self.check))
        self.assertEqual(self.calls,[])
    def test_missing_extra_duplicate_and_missing_digest(self):
        for assets in (self.release["assets"][:-1],
                       self.release["assets"]+[dict(name="unexpected",digest="sha256:"+"a"*64)],
                       self.release["assets"]+[self.release["assets"][0]],
                       [dict(name=a["name"]) for a in self.release["assets"]]):
            self.assertFalse(assets_match(self.entries,dict(self.release,assets=assets)))
    def test_delivery_mismatch_never_skips(self):
        captured = StringIO()
        with redirect_stdout(captured):
            self.assertFalse(identical(self.entries,self.release,"owner/repo","a"*64,
                                       channel=lambda jobs,offsets,**kw:[jobs[0][0]]))
        self.assertIn("No-op delivery check: 79/81", captured.getvalue())
    def test_numbered_release_obligations_are_not_skipped(self):
        release = dict(self.release, tag_name="v11.21")
        self.assertTrue(numbered_ready(self.entries, release, "v11.21", "a"*64))
        self.assertFalse(numbered_ready(self.entries, dict(release, draft=True), "v11.21", "a"*64))
        self.assertFalse(numbered_ready(self.entries, dict(release, assets=release["assets"][:-1]), "v11.21", "a"*64))
        self.assertFalse(numbered_ready(self.entries, release, "v11.21", "b"*64))
        later = dict(self.entries, **{"geosite_RU.dat": "b"*64})
        self.assertTrue(numbered_ready(later, release, "v11.21", "a"*64))

    def test_workflow_skips_only_after_sealing(self):
        workflow=(Path(__file__).resolve().parents[1]/".github/workflows/blank.yml").read_text()
        self.assertLess(workflow.index("Golden routing assertions for DAT"),workflow.index("Check for identical rolling bundle"))
        self.assertLess(workflow.index("Seal approved release bundle"),workflow.index("Check for identical rolling bundle"))
        self.assertIn("needs.build.outputs.release_identical == 'false'",workflow)
        self.assertIn("needs.publication-check.result == 'success'",workflow)
        alert=workflow.split("  schedule-alert:",1)[1].split("    runs-on:",1)[0]
        self.assertIn("contains(needs.*.result, 'failure')",alert)
        self.assertNotIn("'skipped'",alert)
