"""Isolated P0 retirement regression; no network or production writes."""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

import fetch_geosite_sources as fetcher
from locked_geosite_inputs import read_lock, materialize
from propose_geosite_input_lock import propose, RAW_REFS, RELEASES
from audit_source_attribution import DAT_NAMES, TEXT_NAMES

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {"runetfreedom", "hydra", "grimbird", "mvrvntn", "yularzhi",
            "kirill", "davoyan", "w1zardz", "kyoresuas"}


class RetiredSourceTests(unittest.TestCase):
    def setUp(self):
        self.lock = read_lock(ROOT / "data/geosite-inputs.lock.json")
        workflow = (ROOT / ".github/workflows/blank.yml").read_text()
        self.env = dict(re.findall(r"^      ([A-Z0-9_]+): ([^\n]+)$", workflow, re.M))
        self.env.update(VPNYASHA_GEOSITE_URL="https://retired.invalid/geosite.dat",
                        VPNYASHA_INPUT_FILE="vpnyasha-geosite.dat")

    def test_no_active_download_or_loader(self):
        with patch.dict(os.environ, self.env, clear=True):
            inputs = fetcher.sources()
        self.assertEqual({s.name for s in inputs}, EXPECTED)
        self.assertEqual(len(inputs), 9)
        self.assertEqual([s.tier for s in inputs].count(1), 2)
        self.assertEqual({(s.name, str(s.output)) for s in inputs},
                         {(r["name"], r["output"]) for r in self.lock["sources"]})
        self.assertEqual(set(DAT_NAMES + TEXT_NAMES) - {"digne"}, EXPECTED)
        for name in (".github/workflows/blank.yml", "tools/build_geosite_dat.sh",
                     "tools/ru-geosite-filter/build.go", "tools/build_ru_category_manifest.py"):
            self.assertNotIn("vpnyasha", (ROOT / name).read_text().lower(), name)

    def test_stale_cache_and_output_do_not_enter_locked_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            previous = Path.cwd()
            try:
                os.chdir(tmp)
                cache = Path(".geosite-source-cache/vpnyasha")
                cache.mkdir(parents=True)
                (cache / "payload").write_bytes(b"stale")
                retired = Path("vpnyasha-geosite.dat")
                retired.write_bytes(b"stale")
                snapshot = Path("snapshot")
                snapshot.mkdir()
                (snapshot / retired).write_bytes(b"stale")
                lock = copy.deepcopy(self.lock)
                for row in lock["sources"]:
                    data = row["name"].encode()
                    row["size"] = len(data)
                    row["sha256"] = hashlib.sha256(data).hexdigest()
                    (snapshot / row["output"]).write_bytes(data)
                with patch.dict(os.environ, self.env, clear=True):
                    inputs = fetcher.sources()
                    materialize(lock, inputs, snapshot,
                                download=lambda *args: self.fail("network contacted"))
                    report = json.loads(Path("geosite_RU_inputs.json").read_text())
                    self.assertEqual({r["name"] for r in report["sources"]}, EXPECTED)
                    self.assertEqual(retired.read_bytes(), b"stale")
                    self.assertEqual((cache / "payload").read_bytes(), b"stale")
                    old = copy.deepcopy(lock)
                    old["sources"].append(dict(name="vpnyasha", output=str(retired)))
                    with self.assertRaisesRegex(ValueError, "does not match"):
                        materialize(old, inputs, snapshot)
            finally:
                os.chdir(previous)

    def test_old_lock_cannot_be_proposed(self):
        self.assertEqual(set(RAW_REFS) | RELEASES, EXPECTED)
        old = copy.deepcopy(self.lock)
        old["sources"].append(dict(name="vpnyasha", output="vpnyasha-geosite.dat"))
        with self.assertRaisesRegex(ValueError, "registry differs"):
            propose(old, Path("unused"), Path("unused"),
                    request=lambda *args: self.fail("network contacted"),
                    fetch=lambda *args: self.fail("network contacted"))
