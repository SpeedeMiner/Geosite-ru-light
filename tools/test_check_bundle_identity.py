import unittest
from pathlib import Path


class BundleIdentityTest(unittest.TestCase):
    def test_workflow_skips_only_after_sealing(self):
        workflow=(Path(__file__).resolve().parents[1]/".github/workflows/blank.yml").read_text()
        self.assertLess(workflow.index("Golden routing assertions for DAT"),workflow.index("Check for identical rolling bundle"))
        self.assertLess(workflow.index("Seal approved release bundle"),workflow.index("Check for identical rolling bundle"))
        self.assertIn('/tmp/geosite-delta delivery identity release-bundle.sha256sum "$BUNDLE_SHA"',workflow)
        self.assertIn("needs.build.outputs.release_identical == 'false'",workflow)
        self.assertIn("needs.publication-check.result == 'success'",workflow)
        alert=workflow.split("  schedule-alert:",1)[1].split("    runs-on:",1)[0]
        self.assertIn("contains(needs.*.result, 'failure')",alert)
        self.assertNotIn("'skipped'",alert)
