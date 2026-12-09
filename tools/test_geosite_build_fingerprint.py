"""Offline tests of conservative scope and fingerprint primitives."""
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

from geosite_build_fingerprint import attribution_scope, canonical_hash, file_identity, projection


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

    def test_audit_markdown_only_and_explicit_force(self):
        self.write("docs/audit/report.md", "new")
        self.write("docs/audit/second.md", "added")
        head = self.commit()
        scope = attribution_scope(self.base, head)
        self.assertFalse(scope["required"])
        self.assertEqual(scope["base_projection"],scope["head_projection"])
        self.assertEqual(scope["changed_paths"],2)
        self.assertTrue(attribution_scope(self.base,head,force=True)["required"])
        self.assertTrue(attribution_scope(head,head)["required"])

    def test_source_or_non_audit_doc_requires_full_attribution(self):
        for name in ("tools/build.py","internal/filter.go","data/geosite-inputs.lock.json",
                     "local/ru.txt","docs/release-recovery.md","docs/audit/input.tsv",
                     ".github/workflows/blank.yml","future-source.bin"):
            self.write(name,"changed")
            head=self.commit()
            with self.subTest(name=name):
                scope=attribution_scope(self.base,head)
                self.assertTrue(scope["required"])
                self.assertNotEqual(scope["base_projection"],scope["head_projection"])
            self.git("reset","--hard",self.base)

    def test_renaming_source_to_doc_and_nonregular_doc_never_skip(self):
        self.git("mv","tools/build.py","docs/audit/build.md")
        head=self.commit()
        self.assertTrue(attribution_scope(self.base,head)["required"])
        self.git("reset","--hard",self.base)
        p=Path("docs/audit/report.md")
        p.unlink()
        p.symlink_to("../../tools/build.py")
        head=self.commit()
        self.assertTrue(attribution_scope(self.base,head)["required"])

    def test_file_hash_binds_exact_bytes_and_canonical_order(self):
        p=Path("tools/build.py")
        before=file_identity(p)
        p.write_text("print('other')")
        self.assertNotEqual(before,file_identity(p))
        self.assertEqual(canonical_hash({"a":1,"b":2}),canonical_hash({"b":2,"a":1}))
        self.assertNotEqual(canonical_hash({"a":1}),canonical_hash({"a":2}))

    def test_missing_git_object_does_not_authorize_skip(self):
        with self.assertRaises(subprocess.CalledProcessError):
            attribution_scope("a"*40,self.base)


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
        self.write("delta","delta-v1")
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
