import tempfile
import subprocess
import sys
import unittest
from pathlib import Path
from zipfile import ZipFile
from discovery_cursor_artifact import decode, restore, NAME

class CursorArtifactTests(unittest.TestCase):
    def test_strict_decoder(self):
        for raw in (b'{"schema_version":1,"schema_version":1}', b'{"schema_version":true}',
                    b'{"schema_version":1,"ct_cursors":[]}', b'{"schema_version":1,"x":NaN}'):
            with self.assertRaises(ValueError):
                decode(raw)
        self.assertEqual(decode(b'{"schema_version":1}'), {"schema_version":1})

    def test_two_cycle_cursor_replay(self):
        # The historical P2.1 two-runner transport was accepted in PR #125.
        # Keep its synthetic CT/inventory regression in ordinary passive CI.
        script = Path(__file__).with_name("discovery_cursor_replay.py")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            original = path / "original.json"
            restored = path / "restored.json"
            archive = path / "cursor.zip"
            subprocess.run([sys.executable, str(script), "first", str(original)], check=True, capture_output=True)
            with ZipFile(archive, "w") as z:
                z.write(original, NAME)
            restore(archive, restored)
            subprocess.run([sys.executable, str(script), "second", str(restored)], check=True, capture_output=True)

    def test_exact_zip_restore_and_reject_other_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            archive = path / "cursor.zip"
            target = path / "restored.json"
            with ZipFile(archive, "w") as z:
                z.writestr(NAME, '{"schema_version":1,"inventory_cursor":"a.example.net"}')
            state = restore(archive, target)
            self.assertEqual(state, decode(target.read_bytes()))
            original = target.read_bytes()
            for filename in ("../"+NAME, "nested/"+NAME, "other.json"):
                with ZipFile(archive, "w") as z:
                    z.writestr(filename, '{"schema_version":1}')
                with self.assertRaises(ValueError):
                    restore(archive, target)
                self.assertEqual(target.read_bytes(), original)

if __name__ == "__main__":
    unittest.main()
