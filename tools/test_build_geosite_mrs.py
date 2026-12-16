"""Go exporter / independent verifier and pinned compiler admission."""
from pathlib import Path
import subprocess
import tempfile
import unittest

from test_build_geosite_srs import FIXTURE, IDN_FIXTURE, NAMES as SRS_NAMES, legacy_verify_assets

CHECKSUM = "geosite_mrs.sha256sum"


def verify_assets(folder, names):
    legacy_verify_assets(folder, names, "mrs")


NAMES = [Path(name).with_suffix(".mrs").name for name in SRS_NAMES]
ROOT = Path(__file__).resolve().parents[1]


class GeoSiteMrsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.delta = Path(tmp.name) / "geosite-delta"
        subprocess.run(["go", "-C", ROOT, "build", "-o", cls.delta, "./tools/geosite-delta"],
                       check=True, timeout=120)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dat = self.root / "geosite_RU.dat"
        self.dat.write_bytes(FIXTURE)
        self.out = self.root / "out"
        self.compiler = self.root / "mihomo"
        self.compiler.write_text('''#!/bin/sh
set -eu
[ "$1 $2" = "convert-ruleset domain" ]
case "$3" in
    text) { printf 'MRS:\\n'; cat "$4"; } > "$5" ;;
    mrs) tail -n +2 "$4" | tac > "$5" ;;
    *) exit 1 ;;
esac
''')
        self.compiler.chmod(0o700)

    def build_fixture(self, output=None):
        result = subprocess.run([self.delta, "mrs-build", "--dat", self.dat,
                                 "--mihomo", self.compiler, "--output-dir", output or self.out,
                                 "--compare-sequential"], capture_output=True, text=True, timeout=60)
        if result.returncode:
            raise ValueError(result.stderr)
        self.assertIn("FORMAT_EQUIVALENT", result.stdout)

    def test_canonical_checksum_manifest_and_file_set(self):
        self.build_fixture()
        verify_assets(self.out, NAMES)
        result = subprocess.run(["sha256sum", "--check", "--strict", CHECKSUM],
                                cwd=self.out, capture_output=True, text=True, check=True)
        self.assertEqual(result.stdout.splitlines(), [f"{name}: OK" for name in NAMES])
        self.assertEqual(self.dat.read_bytes(), FIXTURE)
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), sorted([*NAMES, CHECKSUM]))
        unexpected = self.out / "geosite_UNUSED.mrs"
        unexpected.write_bytes(b"stale")
        with self.assertRaisesRegex(ValueError, "files do not match"):
            verify_assets(self.out, NAMES)
        unexpected.unlink()
        manifest = self.out / CHECKSUM
        original = manifest.read_bytes()
        manifest.write_bytes(original + original.splitlines(keepends=True)[0])
        with self.assertRaisesRegex(ValueError, "checksum manifest"):
            verify_assets(self.out, NAMES)
        manifest.write_bytes(original)
        (self.out / NAMES[0]).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "checksum manifest"):
            verify_assets(self.out, NAMES)

    def test_late_round_trip_failure_does_not_publish_partial_results(self):
        self.build_fixture()
        old = {p.name: p.read_bytes() for p in self.out.iterdir()}
        with self.compiler.open("a") as f:
            f.write('if [ "$3" = mrs ] && [ "${4##*/}" = geosite_RU.mrs ]; then\n'
                    '  printf "+.xn--p1ai\\n" > "$5"\nfi\n')
        for dest in (self.out, self.root / "fresh"):
            with self.assertRaisesRegex(ValueError, "1 missing"):
                self.build_fixture(dest)
        self.assertEqual({p.name: p.read_bytes() for p in self.out.iterdir()}, old)
        self.assertEqual(list((self.root / "fresh").iterdir()), [])

    def test_idn_outside_compact_roots_roundtrip(self):
        self.dat.write_bytes(IDN_FIXTURE)
        self.build_fixture()
        verify_assets(self.out, ["geosite_BLOCK.mrs", "geosite_RU.mrs"])

    def test_explicit_missing_delta_fails_before_archive_fetch(self):
        script = Path(__file__).with_name("build_geosite_mrs.sh")
        run = subprocess.run(["bash", script, "--delta", self.root / "missing-delta",
                              "--dat", self.dat, "--output-dir", self.out],
                             capture_output=True, text=True, timeout=5)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("invalid geosite-delta executable", run.stderr)
        self.assertFalse(self.out.exists())

    def test_incorrect_archive_fails_before_decompression(self):
        archive = self.root / "mihomo.gz"
        archive.write_bytes(b"untrusted archive")
        script = Path(__file__).with_name("build_geosite_mrs.sh")
        run = subprocess.run(["bash", script, "--mihomo-archive", archive, "--dat", self.dat,
                              "--output-dir", self.out], capture_output=True, text=True, check=False)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("FAILED", run.stdout)
        self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
