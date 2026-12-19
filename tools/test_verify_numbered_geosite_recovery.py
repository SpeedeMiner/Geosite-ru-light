"""Exercise the numbered recovery gate and the receipt transfer contract."""
import os
import shutil
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import verify_numbered_geosite_recovery as recovery
from locked_geosite_inputs import locked_cli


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
            binary = locked_cli()[1]
            with patch.dict(os.environ, {"OUTPUT_FILE": str(sentinel),
                                         "RU_APPROVED_MANIFEST": str(sentinel),
                                         "GEOSITE_INPUT_DELTA": str(sentinel),
                                         "GEOSITE_CATEGORY_DELTA": str(sentinel)}):
                subprocess.run([binary, "numbered-recovery", "replay-work", root, snapshot, work], check=True)
            self.assertEqual((work / recovery.DAT).read_text(),
                             "ruretired:ruunregisteredlocked input")
            self.assertEqual((work / recovery.CHECK).read_text(),
                             f"{recovery.digest(work / recovery.DAT)}  {recovery.DAT}\n")
            self.assertFalse(sentinel.exists())
            self.assertFalse((root / recovery.DAT).exists())
            self.assertFalse((snapshot / recovery.DAT).exists())



if __name__ == "__main__":
    unittest.main()
