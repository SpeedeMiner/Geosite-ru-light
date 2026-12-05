import hashlib
from pathlib import Path
import tempfile
import unittest
from verify_geosite_distribution import manifest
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
