"""Exercise the numbered recovery gate and the receipt transfer contract."""
import hashlib
import json
import os
import shutil
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import verify_numbered_geosite_recovery as recovery


class NumberedRecoveryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(self.root)
        self.receipt = self.root / recovery.RECEIPT
        self.sha = hashlib.sha256(b"candidate DAT").hexdigest()
        self.files = dict.fromkeys(recovery.NAMES, b"report\n")
        self.files[recovery.DAT] = b"candidate DAT"
        self.files[recovery.CHECK] = f"{self.sha}  {recovery.DAT}\n".encode()
        for name, content in self.files.items():
            Path(name).write_bytes(content)
        recovery.LOCK.parent.mkdir()
        recovery.LOCK.write_text("reviewed lock fixture\n")
        self.baseline = {"commit": "a" * 40, "assets": recovery.asset_pins(self.root)}
        recovery.REGISTRY.write_text(json.dumps({"schema": 1, "repository": "SpeedeMiner/Geosite-ru-light",
                                                 "releases": {"v11.6": self.baseline}}))
        self.archive = self.patch("create", side_effect=lambda inputs, tree, archive: archive.write_bytes(b"ZIP"))
        self.restore = self.patch("restore")
        self.stage = self.patch("stage_release", return_value=self.baseline)
        self.replay = self.patch("replay", side_effect=self.fixture_replay)

    def patch(self, name, **kwargs):
        mocked = patch.object(recovery, name, **kwargs)
        self.addCleanup(mocked.stop)
        return mocked.start()

    def fixture_replay(self, root, snapshot, work):
        work.mkdir()
        for name, content in self.files.items():
            (work / name).write_bytes(content)

    def check(self, sha=None):
        recovery.check("v11.7", sha or self.sha, "v11.6", self.receipt)

    def verify(self, digest=None):
        recovery.verify_receipt("v11.7", self.sha, "v11.6", self.root,
                                digest or recovery.digest(self.receipt), self.receipt)

    def test_full_check_and_publisher_receipt_validation(self):
        self.check()
        self.verify()
        self.archive.assert_called_once()
        self.restore.assert_called_once()
        self.replay.assert_called_once()
        self.stage.assert_called_once()
        self.assertEqual(self.stage.call_args.args[0], "v11.6")
        self.assertEqual(json.loads(self.receipt.read_text())["candidate_assets"],
                         recovery.asset_pins(self.root))

    def test_ordinary_rolling_candidate_does_not_replay_or_fetch_baseline(self):
        self.check("0" * 64)
        self.archive.assert_not_called()
        self.stage.assert_not_called()
        self.assertFalse(self.receipt.exists())

    def test_replay_difference_in_any_report_prevents_receipt(self):
        self.files[recovery.NAMES[-1]] = b"altered replay report\n"
        with self.assertRaisesRegex(ValueError, "archive replay differs"):
            self.check()
        self.stage.assert_not_called()
        self.assertFalse(self.receipt.exists())

    def test_missing_or_invalid_baseline_prevents_receipt(self):
        self.stage.side_effect = ValueError("pinned asset mismatch")
        with self.assertRaisesRegex(ValueError, "pinned asset mismatch"):
            self.check()
        self.assertFalse(self.receipt.exists())

    def test_receipt_seals_lock_and_all_five_candidate_files(self):
        self.check()
        original = recovery.digest(self.receipt)
        self.receipt.write_text(self.receipt.read_text() + "\n")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            self.verify(original)
        recovery.LOCK.write_text("another lock")
        with self.assertRaisesRegex(ValueError, "reviewed inputs"):
            self.verify()
        Path(recovery.NAMES[-1]).write_text("bad candidate report")
        with self.assertRaisesRegex(ValueError, "does not match approved bundle"):
            self.verify()

    def test_tag_selection(self):
        for tag, previous in (("latest-optimized", "v11.6"), ("v11.7", "v11.7"),
                              ("v11.7", "v11.7.0"), ("v11.7", "v11.8")):
            with self.assertRaises(ValueError):
                recovery.selection(tag, self.sha, previous)
        recovery.selection("v11.7.1", self.sha, "v11.7")


class ReplayIntegrationTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("go") and shutil.which("bash"), "Go and bash required")
    def test_real_replay_compiles_internal_packages_and_uses_isolated_inputs(self):
        # Real replay() and real Go compiler; only upstream payloads and the
        # full DAT builder are replaced by tiny deterministic fixtures.
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root, snapshot, work = base / "source", base / "snapshot", base / "replay"
            for part in ("data", "local", "tools/ru-geosite-filter", "tools/geosite-delta",
                         "internal/ruretired", "internal/ruunregistered"):
                (root / part).mkdir(parents=True)
            (snapshot / "domain-list-community/data").mkdir(parents=True)
            (snapshot / "domain-list-community/data/fixture").write_text("locked tree")
            (snapshot / "input").write_text("locked input")
            module = "github.com/SpeedeMiner/Geosite-ru-light"
            (root / "go.mod").write_text(f"module {module}\n\ngo 1.20\n")
            (root / "go.sum").touch()
            for package in ("ruretired", "ruunregistered"):
                (root / "internal" / package / "fixture.go").write_text(
                    f'package {package}\nconst Value = "{package}"\n')
            (root / "tools/ru-geosite-filter/main.go").write_text(
                'package main\nimport ("fmt"; '
                f'"{module}/internal/ruretired"; '
                f'"{module}/internal/ruunregistered")\n'
                'func main() { fmt.Print(ruretired.Value + ":" + ruunregistered.Value) }\n')
            (root / "tools/geosite-delta/main.go").write_text(
                'package main\nimport ("fmt"; "os"; "path/filepath")\n'
                'func main() { if len(os.Args)==1 { fmt.Print("isolated delta"); return }; '
                'if len(os.Args)!=4 || os.Args[1]!="reviewed-tree" || os.Args[2]!="materialize-archive" { panic("wrong command") }; '
                'for _, k := range []string{"OUTPUT_FILE", "RU_APPROVED_MANIFEST", "GEOSITE_INPUT_DELTA", "GEOSITE_CATEGORY_DELTA"} { if _, ok := os.LookupEnv(k); ok { panic(k) } }; '
                'for _, k := range []string{"GOPROXY", "GOSUMDB", "GOWORK"} { if os.Getenv(k)!="off" { panic(k) } }; '
                'if os.Getenv("GOTOOLCHAIN")!="local" { panic("toolchain") }; '
                'tree, err := os.ReadFile("domain-list-community/data/fixture"); if err!=nil || string(tree)!="locked tree" { panic("tree") }; '
                'b, err := os.ReadFile(filepath.Join(os.Args[3], "input")); if err!=nil { panic(err) }; '
                'if err=os.WriteFile("materialized", b, 0644); err!=nil { panic(err) } }\n')
            (root / "tools/build_geosite_dat.sh").write_text(
                'set -eu\n[[ "$GEOSITE_CATEGORY_DELTA" == "$PWD/recovery-delta" ]]\n'
                '[[ $("$GEOSITE_CATEGORY_DELTA") == "isolated delta" ]]\n'
                '[[ ! -v GEOSITE_INPUT_DELTA ]]\n'
                '"$1" > geosite_RU.dat\ncat materialized >> geosite_RU.dat\n')
            sentinel = base / "must-not-write"
            with patch.dict(os.environ, {"OUTPUT_FILE": str(sentinel),
                                         "RU_APPROVED_MANIFEST": str(sentinel),
                                         "GEOSITE_INPUT_DELTA": str(sentinel),
                                         "GEOSITE_CATEGORY_DELTA": str(sentinel)}):
                recovery.replay(root, snapshot, work)
            self.assertEqual((work / recovery.DAT).read_text(),
                             "ruretired:ruunregisteredlocked input")
            self.assertEqual((work / recovery.CHECK).read_text(),
                             f"{recovery.digest(work / recovery.DAT)}  {recovery.DAT}\n")
            self.assertFalse(sentinel.exists())
            self.assertFalse((root / recovery.DAT).exists())
            self.assertFalse((snapshot / recovery.DAT).exists())

    def test_current_replay_does_not_stage_or_authorize_release(self):
        with patch.object(recovery, "verify_archive_replay") as replay, \
                patch.object(recovery, "stage_release") as stage:
            recovery.replay_current()
            replay.assert_called_once()
            stage.assert_not_called()


if __name__ == "__main__":
    unittest.main()
