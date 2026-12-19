import subprocess
from pathlib import Path
import tempfile
import unittest

import re
from build_geosite_srs import fields, parse_dat

CHECKSUM = "geosite_srs.sha256sum"
CATEGORY = re.compile(r"[A-Z0-9]+(?:-[A-Z0-9]+)*")
DOMAIN_FIELDS = {2: "domain_suffix", 3: "domain"}


def legacy_parse_dat(dat):
    """Independent pre-Go strict reader, retained only as a parity oracle."""
    categories = {}
    for _, site in fields(dat.read_bytes(), {1: 2}):
        category = None
        rules = {field: set() for field in DOMAIN_FIELDS.values()}
        for number, value in fields(site, {1: 2, 2: 2}):
            if number == 1:
                if category is not None:
                    raise ValueError("duplicate category name field")
                category = value.decode("ascii")
                continue
            # Domain attributes and any fields that the DAT writer does not emit
            # are rejected. In proto3 an omitted type is Plain (0), unsupported here.
            row = list(fields(value, {1: 0, 2: 2}))
            domain = dict(row)
            field = DOMAIN_FIELDS.get(domain.get(1, 0))
            host = domain.get(2, b"").decode("utf-8")
            if len(domain) != len(row) or field is None or not host:
                raise ValueError(f"invalid or unsupported GeoSite rule in {category}: {host!r}")
            if host in rules[field]:
                raise ValueError(f"duplicate {field} rule in {category}: {host!r}")
            rules[field].add(host)
        if category is None or not CATEGORY.fullmatch(category) or category in categories:
            raise ValueError(f"invalid or duplicate GeoSite category: {category!r}")
        if not any(rules.values()):
            raise ValueError(f"empty GeoSite category: {category}")
        categories[category] = {field: sorted(hosts) for field, hosts in rules.items() if hosts}
    if not {"RU", "BLOCK"} <= categories.keys():
        raise ValueError("GeoSite Light DAT must contain RU and BLOCK")
    return categories


def legacy_verify_assets(folder, names, fmt):
    """Independent pre-Go verifier, retained exclusively as a test oracle."""
    from hashlib import sha256
    if {path.name for path in folder.glob(f"geosite_*.{fmt}")} != set(names):
        raise ValueError(f"{fmt.upper()} files do not match GeoSite DAT categories")
    lines = []
    for name in names:
        path = folder / name
        if not path.is_file() or path.is_symlink() or not path.stat().st_size:
            raise ValueError(f"invalid {fmt.upper()} asset: {name}")
        lines.append(f"{sha256(path.read_bytes()).hexdigest()}  {name}\n")
    manifest = folder / f"geosite_{fmt}.sha256sum"
    expected = "".join(lines)
    error = f"{fmt.upper()} checksum manifest does not match exported files"
    if manifest.is_symlink():
        raise ValueError(error)
    if fmt == "srs":
        if manifest.read_text(encoding="ascii") != expected:
            raise ValueError(error)
    elif manifest.read_bytes() != expected.encode("ascii"):
        raise ValueError(error)


def legacy_verify(dat, folder, fmt):
    names = [f"geosite_{category}.{fmt}" for category in sorted(legacy_parse_dat(dat))]
    legacy_verify_assets(folder, names, fmt)
    return names + [f"geosite_{fmt}.sha256sum"]


def verify_assets(folder, names):
    legacy_verify_assets(folder, names, "srs")


def varint(value):
    out = bytearray()
    while value > 127:
        out.append((value & 127) | 128)
        value >>= 7
    return bytes(out) + bytes([value])


def message(field, value):
    return varint(field * 8 + 2) + varint(len(value)) + value


def site(name, entries):
    result = message(1, name.encode())
    for kind, host, extra in entries:
        result += message(2, b"\x08" + varint(kind) + message(2, host.encode()) + extra)
    return message(1, result)


FIXTURE = (
    site("RU", [(2, "xn--p1ai", b""), (3, "allowed.example.org", b"")])
    + site("BLOCK", [(2, "example.net", b"")])
    + site("GOOGLE-PLAY", [(2, "play.example.com", b"")])
)
NAMES = ["geosite_BLOCK.srs", "geosite_GOOGLE-PLAY.srs", "geosite_RU.srs"]
IDN_FIXTURE = (
    site("RU", [(2, "xn--e1afmkfd.example", b""), (3, "api.xn--bcher-kva.example", b"")])
    + site("BLOCK", [(3, "xn--fsqu00a.example", b"")])
)
IDN_RULES = {
    "RU": {"domain": ["api.xn--bcher-kva.example"], "domain_suffix": ["xn--e1afmkfd.example"]},
    "BLOCK": {"domain": ["xn--fsqu00a.example"]},
}


class GeoSiteSrsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.delta = Path(tmp.name) / "geosite-delta"
        subprocess.run(["go", "-C", Path(__file__).resolve().parents[1], "build", "-o",
                        cls.delta, "./tools/geosite-delta"], check=True, timeout=120)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dat = self.root / "test.dat"
        self.dat.write_bytes(FIXTURE)
        self.out = self.root / "out"
        self.compiler = self.root / "sing-box"
        self.compiler.write_text('''#!/bin/sh
set -eu
[ "$1" = rule-set ]
cp "$5" "$4"
''')
        self.compiler.chmod(0o700)

    def build_fixture(self, output=None):
        result = subprocess.run([self.delta, "srs-build", "--dat", self.dat,
                                 "--sing-box", self.compiler, "--output-dir", output or self.out,
                                 "--compare-sequential"], capture_output=True, text=True, timeout=60)
        if result.returncode:
            raise ValueError(result.stderr)
        self.assertIn("FORMAT_EQUIVALENT", result.stdout)

    def test_parse_preserves_exact_and_suffix_types_in_separate_categories(self):
        self.assertEqual(parse_dat(self.dat), {
            "RU": {"domain": ["allowed.example.org"], "domain_suffix": ["xn--p1ai"]},
            "BLOCK": {"domain_suffix": ["example.net"]},
            "GOOGLE-PLAY": {"domain_suffix": ["play.example.com"]},
        })

    def test_reject_unrepresentable_or_unsafe_dat(self):
        for invalid in (
            FIXTURE[:-1],
            FIXTURE + site("../RU", [(2, "example.org", b"")]),
            FIXTURE + site("RU", [(2, "example.org", b"")]),
            FIXTURE + site("OTHER", [(0, "example.org", b"")]),
            FIXTURE + site("OTHER", [(1, "example.org", b"")]),
            FIXTURE + site("OTHER", [(3, "example.org", message(3, b"attribute"))]),
            FIXTURE + site("OTHER", []),
            site("BLOCK", [(2, "example.org", b"")]),
        ):
            with self.subTest(invalid=invalid):
                self.dat.write_bytes(invalid)
                with self.assertRaises(ValueError):
                    parse_dat(self.dat)

    def test_go_dat_inventory_matches_legacy_reader(self):
        typed = (site("RU", [(3, "Example.org", b""), (2, "Example.org", b""),
                             (3, "é.example", b""), (3, "例.example", b""),
                             (3, "a.example", b""), (2, "example.org.", b"")])
                 + site("BLOCK", [(3, "blocked.example", b"")]))
        for raw in (FIXTURE, IDN_FIXTURE, typed):
            with self.subTest(raw=raw):
                self.dat.write_bytes(raw)
                self.assertEqual(parse_dat(self.dat, go_binary=self.delta), legacy_parse_dat(self.dat))
                self.assertEqual(parse_dat(self.dat), legacy_parse_dat(self.dat))
        invalid = (
            b"", FIXTURE[:-1], FIXTURE + site("RU", [(3, "dup.example", b"")]),
            FIXTURE + site("OTHER", [(2, "dup.example", b""), (2, "dup.example", b"")]),
            FIXTURE + site("OTHER", [(3, "attr.example", message(3, b"attribute"))]),
            FIXTURE + site("OTHER", [(3, "dup.example", message(2, b"extra"))]),
            FIXTURE + site("OTHER", [(3, "dup.example", b"\x08\x03")]),
            FIXTURE + site("OTHER", [(0, "unsupported.example", b"")]),
            FIXTURE + site("OTHER", [(1, "unsupported.example", b"")]),
            FIXTURE + site("OTHER", []), FIXTURE + site("../RU", [(2, "x.example", b"")]),
            site("RU", [(3, "only.example", b"")]),
            site("BLOCK", [(3, "only.example", b"")]),
            FIXTURE + message(1, message(1, b"OTHER") + message(1, b"OTHER")),
            FIXTURE + message(1, message(1, b"OTHER") + message(2, b"\x08\x03" + message(2, b"\xff"))),
            FIXTURE + varint((2**32 + 1) * 8 + 2) + b"\x00",
        )
        for raw in invalid:
            with self.subTest(raw=raw):
                self.dat.write_bytes(raw)
                with self.assertRaises(ValueError):
                    legacy_parse_dat(self.dat)
                for binary in (None, self.delta):
                    with self.assertRaises(ValueError):
                        parse_dat(self.dat, go_binary=binary)

    def test_build_side_verify_assets_matches_publisher(self):
        from hashlib import sha256
        cases = ("valid", "crlf", "missing", "extra", "tampered", "empty",
                 "asset-link", "manifest-link", "manifest-missing", "manifest-invalid",
                 "manifest-duplicate", "dat-truncated", "dat-duplicate")
        for fmt in ("srs", "mrs"):
            names = [Path(name).with_suffix("." + fmt).name for name in NAMES]
            checksum = f"geosite_{fmt}.sha256sum"
            for case in cases:
                with self.subTest(format=fmt, case=case):
                    folder = self.root / f"{fmt}-{case}"
                    folder.mkdir()
                    for name in names:
                        (folder / name).write_bytes(name.encode())
                    manifest = folder / checksum
                    original = "".join(f"{sha256(name.encode()).hexdigest()}  {name}\n"
                                       for name in names).encode()
                    manifest.write_bytes(original)
                    asset = folder / names[0]
                    self.dat.write_bytes(FIXTURE)
                    if case == "crlf":
                        manifest.write_bytes(original.replace(b"\n", b"\r\n"))
                    elif case == "missing":
                        asset.unlink()
                    elif case == "extra":
                        (folder / f"geosite_EXTRA.{fmt}").write_bytes(b"extra")
                    elif case == "tampered":
                        asset.write_bytes(b"changed")
                    elif case == "empty":
                        asset.write_bytes(b"")
                    elif case in ("asset-link", "manifest-link"):
                        target = asset if case == "asset-link" else manifest
                        backup = folder / "backup"
                        target.rename(backup)
                        target.symlink_to(backup)
                    elif case == "manifest-missing":
                        manifest.unlink()
                    elif case == "manifest-invalid":
                        manifest.write_bytes(b"\xff")
                    elif case == "manifest-duplicate":
                        manifest.write_bytes(original + original)
                    elif case == "dat-truncated":
                        self.dat.write_bytes(FIXTURE[:-1])
                    elif case == "dat-duplicate":
                        self.dat.write_bytes(FIXTURE + FIXTURE)
                    args = ["--dat", self.dat, "--output-dir", folder]
                    try:
                        legacy_stdout = ("\n".join(legacy_verify(self.dat, folder, fmt)) + "\n").encode()
                        legacy_accepted = True
                    except (ValueError, OSError):
                        legacy_stdout = b""
                        legacy_accepted = False
                    go = subprocess.run([self.delta, "format-verify-assets", "--format", fmt, *args],
                                        capture_output=True, timeout=15)
                    accepted = case == "valid" or (case == "crlf" and fmt == "srs")
                    self.assertEqual(legacy_accepted, accepted)
                    self.assertEqual(go.returncode == 0, accepted, go.stderr)
                    self.assertEqual(go.stdout, legacy_stdout)
                    if accepted:
                        self.assertEqual(go.stdout.decode().splitlines(), [*names, checksum])
                    else:
                        self.assertEqual(go.stdout, b"")

    def test_compatibility_verify_cli(self):
        from hashlib import sha256
        for fmt in ("srs", "mrs"):
            with self.subTest(format=fmt):
                folder = self.root / fmt
                folder.mkdir()
                names = [Path(name).with_suffix("." + fmt).name for name in NAMES]
                for name in names:
                    (folder / name).write_bytes(name.encode())
                (folder / f"geosite_{fmt}.sha256sum").write_text("".join(
                    f"{sha256(name.encode()).hexdigest()}  {name}\n" for name in names))
                args = ["python3", Path(__file__).with_name(f"build_geosite_{fmt}.py"),
                        "verify-assets", "--dat", self.dat, "--output-dir", folder]
                run = subprocess.run(args, capture_output=True, text=True, timeout=60)
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertEqual(run.stdout.splitlines(), legacy_verify(self.dat, folder, fmt))
                (folder / names[0]).write_bytes(b"tampered")
                run = subprocess.run(args, capture_output=True, text=True, timeout=60)
                self.assertNotEqual(run.returncode, 0)
                self.assertEqual(run.stdout, "")

    def test_promotion_seal_uses_go_and_preserves_asset_bytes(self):
        from hashlib import sha256
        from apply_auto_promotion import seal_bundle
        from routing_assertions import CATEGORIES

        root = self.root / "promotion"
        root.mkdir()
        (root / ".promotion-delta").symlink_to(self.delta)
        dat = root / "geosite_RU.dat"
        dat.write_bytes(b"".join(site(name, [(3, "api.example.org", b"")])
                                 for name in sorted(CATEGORIES)))
        expected = sha256(dat.read_bytes()).hexdigest()
        names = [dat.name, "geosite_RU.dat.sha256sum", "geosite_RU_categories.txt",
                 "geosite_RU_hydra_appended_categories.txt", "geosite_RU_new_sources.txt"]
        (root / names[1]).write_text(f"{expected}  {dat.name}\n")
        for name in names[2:]:
            (root / name).write_text(name + "\n")
        for fmt in ("srs", "mrs"):
            assets = [f"geosite_{category}.{fmt}" for category in sorted(CATEGORIES)]
            for name in assets:
                (root / name).write_bytes(name.encode())
            (root / f"geosite_{fmt}.sha256sum").write_text("".join(
                f"{sha256((root / name).read_bytes()).hexdigest()}  {name}\n" for name in assets))
            # Retain the independent Python verifier as the A/B oracle.
            names.extend(legacy_verify(dat, root, fmt))
        self.assertEqual(len(names), 43)
        original = {name: (root / name).read_bytes() for name in names}
        seal = "".join(f"{sha256(original[name]).hexdigest()}  {name}\n" for name in names).encode()
        output = self.root / "sealed"
        output.mkdir()
        self.assertEqual(seal_bundle(root, output, expected), sha256(seal).hexdigest())
        bundle = output / "validated-bundle"
        self.assertEqual({p.name: p.read_bytes() for p in bundle.iterdir()},
                         dict(original, **{"release-bundle.sha256sum": seal}))
        # Ordinary build and promotion must share the exact ordered seal.
        result = subprocess.check_output([self.delta, "delivery", "seal", root], text=True)
        self.assertEqual(result, f"candidate_sha={expected}\nmanifest_sha={sha256(seal).hexdigest()}\n")
        self.assertEqual((root / "release-bundle.sha256sum").read_bytes(), seal)
        with self.assertRaises(subprocess.CalledProcessError):
            seal_bundle(root, output, expected)
        self.assertEqual({p.name: p.read_bytes() for p in bundle.iterdir()},
                         dict(original, **{"release-bundle.sha256sum": seal}))
        for fmt in ("srs", "mrs"):
            with self.subTest(format=fmt):
                name = f"geosite_RU.{fmt}"
                (root / name).write_bytes(b"tampered")
                rejected = self.root / f"rejected-{fmt}"
                rejected.mkdir()
                with self.assertRaises(subprocess.CalledProcessError):
                    seal_bundle(root, rejected, expected)
                self.assertFalse((rejected / "validated-bundle").exists())
                (root / name).write_bytes(original[name])
        invalid = self.root / "rejected-core"
        invalid.mkdir()
        core = root / "geosite_RU_categories.txt"
        core.unlink()
        core.symlink_to(bundle / core.name)
        with self.assertRaises(subprocess.CalledProcessError):
            seal_bundle(root, invalid, expected)
        self.assertFalse((invalid / "validated-bundle").exists())

    def test_roundtrip_checksum_and_unexpected_assets(self):
        self.build_fixture()
        verify_assets(self.out, NAMES)
        (self.out / "geosite_UNUSED.srs").write_bytes(b"unexpected")
        with self.assertRaisesRegex(ValueError, "files do not match"):
            verify_assets(self.out, NAMES)
        (self.out / "geosite_UNUSED.srs").unlink()
        (self.out / "geosite_BLOCK.srs").write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "checksum manifest"):
            verify_assets(self.out, NAMES)

    def test_idn_outside_compact_roots_roundtrip(self):
        from routing_assertions import matches
        self.dat.write_bytes(IDN_FIXTURE)
        categories = parse_dat(self.dat)
        self.assertEqual(categories, IDN_RULES)
        rules = categories["RU"]
        for host in ("api.xn--bcher-kva.example", "xn--e1afmkfd.example", "a.xn--e1afmkfd.example"):
            self.assertTrue(matches(host, rules), host)
        for host in ("a.api.xn--bcher-kva.example", "xn--bcher-kva.example",
                     "prefixxn--e1afmkfd.example", "xn--e1afmkfd.example.org"):
            self.assertFalse(matches(host, rules), host)
        self.build_fixture()
        verify_assets(self.out, ["geosite_BLOCK.srs", "geosite_RU.srs"])

    def test_explicit_missing_delta_fails_before_archive_fetch(self):
        script = Path(__file__).with_name("build_geosite_srs.sh")
        run = subprocess.run(["bash", script, "--delta", self.root / "missing-delta",
                              "--dat", self.dat, "--output-dir", self.out],
                             capture_output=True, text=True, timeout=5)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("invalid geosite-delta executable", run.stderr)
        self.assertFalse(self.out.exists())

    def test_incorrect_offline_archive_fails_before_extraction(self):
        import subprocess
        archive = self.root / "sing-box.tar.gz"
        archive.write_bytes(b"untrusted archive")
        script = Path(__file__).with_name("build_geosite_srs.sh")
        run = subprocess.run(
            ["bash", script, "--sing-box-archive", archive, "--dat", self.dat,
             "--output-dir", self.out], capture_output=True, text=True, check=False)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("FAILED", run.stdout)
        self.assertFalse(self.out.exists())

    def test_exact_to_suffix_widening_blocks_all_output(self):
        self.build_fixture()
        old = {p.name: p.read_bytes() for p in self.out.iterdir()}
        with self.compiler.open("a") as f:
            f.write('''if [ "$2" = decompile ] && [ "${5##*/}" = geosite_RU.srs ]; then
  printf '%s\\n' '{"version":1,"rules":[{"domain_suffix":["xn--p1ai","allowed.example.org"]}]}' > "$4"
fi
''')
        for dest in (self.out, self.root / "fresh"):
            with self.assertRaisesRegex(ValueError, "changed match types"):
                self.build_fixture(dest)
        self.assertEqual({p.name: p.read_bytes() for p in self.out.iterdir()}, old)
        self.assertEqual(list((self.root / "fresh").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
