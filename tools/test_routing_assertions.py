import unittest
from pathlib import Path
from routing_assertions import matches, load, check

class RoutingAssertionsTests(unittest.TestCase):
    def test_exact_and_suffix_boundaries(self):
        rules = {"domain": ["api.example.com"], "domain_suffix": ["ru", "example.net"]}
        for host in ["api.example.com", "ru", "a.ru", "example.net", "a.example.net"]:
            self.assertTrue(matches(host, rules), host)
        for host in ["x.api.example.com", "example.com", "notru", "badexample.net", "example.net.org"]:
            self.assertFalse(matches(host, rules), host)

    def test_checked_in_fixture(self):
        data = load(Path(__file__).resolve().parents[1] / "tests/routing_assertions.yaml")
        self.assertIn("habr.com", data["must_not_match_ru"])
        self.assertIn("gosuslugi.ru", data["must_match_ru"])

    def test_regression_is_rejected(self):
        with self.assertRaises(ValueError):
            check(Path(__file__).resolve().parents[1] / "tests/routing_assertions.yaml",
                  {"domain_suffix": ["com"]}, "broken")

    def test_go_dat_assertions_matches_independent_python_oracle(self):
        import contextlib
        import io
        import json
        import subprocess
        import tempfile
        from test_build_geosite_srs import legacy_parse_dat as parse_dat
        from routing_assertions import CATEGORIES
        from test_build_geosite_srs import site

        repo = Path(__file__).resolve().parents[1]
        assertions = repo / "tests/routing_assertions.yaml"
        positive = load(assertions)["must_match_ru"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            delta = root / "geosite-delta"
            subprocess.run(["go", "-C", repo, "build", "-o", delta,
                            "./tools/geosite-delta"], check=True, timeout=120)
            dat = root / "fixture.dat"
            other = {name: site(name, [(3, "fixture.example", b"")])
                     for name in sorted(CATEGORIES - {"RU"})}
            ru = [(3, host, b"") for host in positive if not host.endswith(".ru")]
            ru.append((2, "ru", b""))
            valid = site("RU", ru) + b"".join(other.values())
            cases = {
                "valid": (valid, assertions, True),
                "missing positive": (site("RU", ru[1:]) + b"".join(other.values()), assertions, False),
                "forbidden suffix": (site("RU", ru + [(2, "habr.com", b"")]) + b"".join(other.values()), assertions, False),
                "missing category": (valid[:-len(other["YOUTUBE"])], assertions, False),
                "replaced category": (valid[:-len(other["YOUTUBE"])] + site("OTHER", [(3, "fixture.example", b"")]), assertions, False),
                "extra category": (valid + site("OTHER", [(3, "fixture.example", b"")]), assertions, False),
                "duplicate category": (valid + other["BLOCK"], assertions, False),
                "truncated": (valid[:-1], assertions, False),
                "duplicate rule": (site("RU", ru + [ru[0]]) + b"".join(other.values()), assertions, False),
                "unsupported type": (site("RU", ru + [(1, "other", b"")]) + b"".join(other.values()), assertions, False),
            }
            bad = root / "bad.json"
            bad.write_text(json.dumps({"must_match_ru": positive, "must_not_match_ru": [positive[0]]}))
            cases["duplicate assertion"] = (valid, bad, False)
            for name, (raw, config, expected) in cases.items():
                with self.subTest(case=name):
                    dat.write_bytes(raw)
                    output = io.StringIO()
                    try:
                        cats = parse_dat(dat)
                        if set(cats) != CATEGORIES:
                            raise ValueError("published category contract changed")
                        with contextlib.redirect_stdout(output):
                            check(config, cats["RU"], "DAT")
                        accepted = True
                    except ValueError:
                        accepted = False
                    go = subprocess.run([delta, "dat-assertions", "--dat", dat,
                                         "--assertions", config], capture_output=True,
                                        text=True, timeout=15)
                    self.assertEqual(accepted, expected)
                    self.assertEqual(go.returncode == 0, expected, go.stderr)
                    if expected:
                        self.assertEqual(go.stdout, output.getvalue())
