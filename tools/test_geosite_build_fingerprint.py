"""Offline tests of fingerprint observation primitives."""
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

from geosite_build_fingerprint import canonical_hash, file_identity


class FingerprintTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        previous = os.getcwd()
        os.chdir(tmp.name)
        self.addCleanup(os.chdir, previous)
        self.git("init", "-b", "main")
        self.git("config", "user.name", "fixture")
        self.git("config", "user.email", "fixture@example.org")
        self.write("tools/build.py", "print('build')")
        self.write("docs/audit/report.md", "old")
        self.base = self.commit()

    def git(self, *args):
        return subprocess.check_output(["git", *args], text=True, stderr=subprocess.STDOUT).strip()

    def write(self, name, value):
        path = Path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value)

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-m", "fixture change")
        return self.git("rev-parse", "HEAD")

    def test_file_hash_binds_exact_bytes_and_canonical_order(self):
        p=Path("tools/build.py")
        before=file_identity(p)
        p.write_text("print('other')")
        self.assertNotEqual(before,file_identity(p))
        self.assertEqual(canonical_hash({"a":1,"b":2}),canonical_hash({"b":2,"a":1}))
        self.assertNotEqual(canonical_hash({"a":1}),canonical_hash({"a":2}))

    def test_observation_binds_materialized_inputs_and_policy(self):
        from unittest.mock import patch
        from fetch_geosite_sources import Source
        import geosite_build_fingerprint as fp
        self.write("local/ru.txt","domain:example.org")
        self.write("local/block.txt","domain:blocked.example")
        self.write("data/v11-approved-effective-ru.txt","full:example.org")
        self.commit()
        tree=Path("domain-list-community")
        self.write("domain-list-community/LICENSE","fixture license")
        self.write("domain-list-community/data/category-ru","domain:example.org")
        subprocess.run(["git","-C",str(tree),"init","-b","main"],check=True,capture_output=True)
        for args in (("config","user.name","fixture"),("config","user.email","fixture@example.org"),
                     ("add","."),("commit","-m","data")):
            subprocess.run(["git","-C",str(tree),*args],check=True,capture_output=True)
        self.write("source.dat","source-v1")
        self.write("filter","filter-v1")
        # Keep this test focused on the observation contract. The Go projection
        # itself is exercised against real Git trees by attribution_scope_test.go.
        self.write("delta", "#!/bin/sh\nprintf '%064d\\n' 0\n")
        Path("delta").chmod(0o755)
        with patch.object(fp,"sources",return_value=[Source("fixture","https://example.org/data",Path("source.dat"),1)]), \
                patch.dict(os.environ,{"LOCAL_RU_INPUT_FILE":"local/ru.txt",
                                        "LOCAL_BLOCK_INPUT_FILE":"local/block.txt",
                                        "RU_APPROVED_MANIFEST":"data/v11-approved-effective-ru.txt",
                                        "MIN_RU_RULES":"1"}):
            first=fp.observe(Path("filter"),Path("delta"),"locked")
            self.assertFalse(first["authorization"])
            self.assertEqual(first,fp.observe(Path("filter"),Path("delta"),"locked"))
            for name,new in (("source.dat","source-v2"),
                             ("domain-list-community/data/category-ru","domain:other.org"),
                             ("filter","filter-v2")):
                with self.subTest(name=name):
                    old=Path(name).read_text()
                    self.write(name,new)
                    self.assertNotEqual(first["fingerprint"],
                                        fp.observe(Path("filter"),Path("delta"),"locked")["fingerprint"])
                    self.write(name,old)
            self.assertNotEqual(first["fingerprint"],
                                fp.observe(Path("filter"),Path("delta"),"live")["fingerprint"])
            self.write("local/ru.txt","domain:other.org")
            with self.assertRaisesRegex(ValueError,"tracked build files changed"):
                fp.observe(Path("filter"),Path("delta"),"locked")
