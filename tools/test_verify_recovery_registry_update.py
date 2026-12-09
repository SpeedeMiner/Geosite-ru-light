import copy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import verify_recovery_registry_update as registry
from stage_geosite_rollback import REPO, NAMES
from test_geosite_recovery import pin


class RegistryUpdateTests(unittest.TestCase):
    def setUp(self):
        self.old = {"schema": 1, "repository": REPO,
                    "releases": {"v11.20": {"commit": "a" * 40, "assets": {}}}}
        self.new = copy.deepcopy(self.old)
        self.new["releases"]["v11.21"] = {"commit": "b" * 40, "assets": {}}

    def test_append_only(self):
        self.assertEqual(registry.added_tags(self.old, self.old), [])
        self.assertEqual(registry.added_tags(self.old, self.new), ["v11.21"])
        for mutation in ("remove", "change"):
            candidate = copy.deepcopy(self.new)
            if mutation == "remove":
                del candidate["releases"]["v11.20"]
            else:
                candidate["releases"]["v11.20"]["commit"] = "c" * 40
            with self.assertRaisesRegex(ValueError, "historical recovery pins"):
                registry.added_tags(self.old, candidate)

    def test_remote_commit_handles_lightweight_and_annotated_tags(self):
        ref = "refs/tags/v11.21"
        for response, expected in (
            (f'{"a"*40}\t{ref}\n', "a"*40),
            (f'{"a"*40}\t{ref}\n{"b"*40}\t{ref}^{{}}\n', "b"*40),
        ):
            with patch.object(registry.subprocess, "check_output", return_value=response):
                self.assertEqual(registry.remote_commit("v11.21"), expected)
        with patch.object(registry.subprocess, "check_output", return_value=""):
            with self.assertRaisesRegex(ValueError, "not found"):
                registry.remote_commit("v11.21")

    def test_unchanged_registry_does_not_contact_network(self):
        with TemporaryDirectory() as tmp:
            p = Path(tmp) / "registry.json"
            p.write_text(json.dumps(self.old))
            with patch.object(registry, "remote_commit") as remote, \
                    patch.object(registry, "stage_release") as stage:
                registry.verify(p, p)
                remote.assert_not_called()
                stage.assert_not_called()

    def test_source_commit_mismatch_fails_before_download(self):
        with TemporaryDirectory() as tmp:
            old, new = Path(tmp) / "old.json", Path(tmp) / "new.json"
            old.write_text(json.dumps(self.old))
            self.new["releases"]["v11.21"]["assets"] = {
                name: pin(b"fixture") for name in NAMES
            }
            new.write_text(json.dumps(self.new))
            with patch.object(registry, "remote_commit", return_value="c"*40), \
                    patch.object(registry, "stage_release") as stage:
                with self.assertRaisesRegex(ValueError, "source commit mismatch"):
                    registry.verify(old, new)
                stage.assert_not_called()
