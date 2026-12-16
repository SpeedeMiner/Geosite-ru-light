import unittest
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from build_geosite_srs import parse_dat
from routing_assertions import CATEGORIES
from test_build_geosite_srs import site


# Independent legacy oracle, retained only for parity tests.
def covered(host,rules,root=False):
    return (not root and host in rules.get("domain",())) or any(
        host==suffix or host.endswith("."+suffix) for suffix in rules.get("domain_suffix",()))


def delta(a,b):
    return sorted(kind+":"+host for field,kind in (("domain","full"),("domain_suffix","domain"))
                  for host in a.get(field,()) if not covered(host,b,field=="domain_suffix"))


class AttributionTest(unittest.TestCase):
    def test_label_boundary_and_types(self):
        old={"domain":["a.example.com","notexample.net"],"domain_suffix":["example.net"]}
        new={"domain":["example.net"],"domain_suffix":["example.com"]}
        self.assertEqual(delta(old,new),["domain:example.net","full:notexample.net"])
        self.assertFalse(covered("notexample.com",{"domain_suffix":["example.com"]}))
        self.assertFalse(covered("example.net",{"domain":["example.net"]},True))


    def test_parallel_isolated_outputs_and_sequential_equivalence(self):
        import os
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from threading import Barrier, Lock
        from types import SimpleNamespace
        from unittest.mock import patch
        import audit_source_attribution as audit
        from fetch_geosite_sources import Source
        from locked_geosite_inputs import locked_cli
        real_run = audit.subprocess.run
        _, identity_bin = locked_cli()

        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            previous=Path.cwd()
            os.chdir(root)
            try:
                files={key:root/name for key,name in (
                    ("CATEGORY_FILE","categories"),("HYDRA_APPEND_FILE","hydra"),
                    ("LOCAL_RU_INPUT_FILE","ru.txt"),("LOCAL_BLOCK_INPUT_FILE","block"),
                    ("RU_APPROVED_MANIFEST","approved"))}
                for path in files.values():
                    path.write_text("fixture\n")
                manifest="".join(name+"|category-ru\n" for name in audit.DAT_NAMES[1:] if name!="digne")
                files["CATEGORY_FILE"].write_text(manifest)
                (root/"v2fly-corporate-extra-domains.txt").write_text("fixture\n")
                baseline=root/"baseline.dat"
                parts=[site(name, [(3, "example.org", b"")]) for name in sorted(CATEGORIES)]
                control=b"".join(parts)
                reordered=b"".join(reversed(parts))
                baseline.write_bytes(control)
                (root/"filter").write_bytes(b"fixture binary")
                (root/"delta").write_bytes(b"fixture comparator")
                inputs=[]
                for name in audit.DAT_NAMES+audit.TEXT_NAMES:
                    if name!="digne":
                        p=root/(name+".source")
                        p.write_bytes(name.encode())
                        inputs.append(Source(name,"https://example.org/"+name,p,1))
                seen=set()
                lock=Lock()
                barrier=Barrier(2)
                def fake_run(args,**kwargs):
                    if args[1]=="attribution":
                        return real_run([str(identity_bin), *args[1:]], **kwargs)
                    if args[1]=="build":
                        output=Path(args[-1])
                        directory=output.parent
                        suppressed=Path(kwargs["env"]["RU_SUPPRESSED_ROOTS_REPORT"])
                        self.assertEqual(suppressed.parent,directory)
                        self.assertEqual(Path(args[-2]).parent,directory)
                        with lock:
                            self.assertNotIn(directory,seen)
                            seen.add(directory)
                        if directory.parent.name=="primary" and directory.name in audit.NAMES[:2]:
                            barrier.wait(timeout=5)
                        output.write_bytes(control if directory.name in ("control","digne") else reordered)
                        suppressed.write_text(directory.name)
                        Path(args[-2]).write_text(directory.name)
                        return SimpleNamespace(returncode=0,stdout="",stderr="")
                    output=Path(args[2])
                    report=Path(args[3])
                    self.assertEqual(output.parent,report.parent)
                    report.write_text("fixture")
                    return SimpleNamespace(returncode=0,stdout="DELTA RU: release=1 candidate=1 newly_covered=0 lost=0",stderr="")
                with patch.dict(os.environ,{k:str(v) for k,v in files.items()}), \
                        patch.object(audit,"sources",return_value=inputs), \
                        patch.object(audit.subprocess,"run",side_effect=fake_run), \
                        patch.object(audit,"reviewed_tree_revision",return_value="a"*40):
                    result=audit.run(root/"filter",root/"delta",baseline,"locked",workers=2,compare_sequential=True)
                    self.assertEqual([r["source"] for r in result["rows"]],list(audit.NAMES))
                    self.assertEqual(len(seen),2*len(audit.NAMES))
                    self.assertTrue(next(r for r in result["rows"] if r["source"]=="digne")["dat_identical"])
                    self.assertTrue(all(r["typed_identical"] for r in result["rows"]))
                    # Same reported rule counts do not excuse different DAT bytes.
                    def corrupted(args,**kwargs):
                        reply=fake_run(args,**kwargs)
                        if args[1]=="build" and Path(args[-1]).parent.parent.name=="reference":
                            path=Path(args[-1])
                            path.write_bytes(reordered if path.read_bytes()==control else control)
                        return reply
                    seen.clear()
                    files["CATEGORY_FILE"].write_text(manifest+"digne|category-ru\n")
                    # Digne now changes the selected manifest, so its primary
                    # build must execute, not use the cached control.
                    audit.run(root/"filter",root/"delta",baseline,"locked",workers=2,compare_sequential=True)
                    self.assertEqual(len(seen),1+2*len(audit.NAMES))
                    seen.clear()
                    files["CATEGORY_FILE"].write_text(manifest)
                    with patch.object(audit.subprocess,"run",side_effect=corrupted):
                        with self.assertRaisesRegex(ValueError,"differs from sequential"):
                            audit.run(root/"filter",root/"delta",baseline,"locked",workers=2,compare_sequential=True)
                    seen.clear()
                    def changed(args,**kwargs):
                        reply=fake_run(args,**kwargs)
                        if args[1]=="build" and Path(args[-1]).parent.name=="local":
                            inputs[0].output.write_bytes(b"changed input")
                        return reply
                    with patch.object(audit.subprocess,"run",side_effect=changed):
                        with self.assertRaisesRegex(ValueError,"shared attribution inputs changed"):
                            audit.run(root/"filter",root/"delta",baseline,"locked",workers=2)
                    seen.clear()
                    def added_category(args,**kwargs):
                        reply=fake_run(args,**kwargs)
                        if args[1]=="build" and Path(args[-1]).parent.name=="local":
                            directory=root/"local"/"categories"
                            directory.mkdir(parents=True)
                            (directory/"new.txt").write_text("domain:example.org\n")
                        return reply
                    with patch.object(audit.subprocess,"run",side_effect=added_category):
                        with self.assertRaisesRegex(ValueError,"shared attribution inputs changed"):
                            audit.run(root/"filter",root/"delta",baseline,"locked",workers=2)
            finally:
                os.chdir(previous)

    def test_invalid_worker_counts_fail_before_build(self):
        import audit_source_attribution as audit
        for count in (0,5,True):
            with self.subTest(count=count),self.assertRaises(ValueError):
                audit.run(None,None,None,"locked",workers=count)

    def test_go_rows_match_legacy_oracle(self):
        from locked_geosite_inputs import locked_cli
        _, binary = locked_cli()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            baseline=root/"baseline.dat"
            candidate=root/"candidate.dat"
            old_ru=[(3,"a.example.com",b""),(3,"notexample.net",b""),(2,"example.net",b"")]
            others={name:site(name,[(3,"example.org",b"")]) for name in sorted(CATEGORIES-{"RU"})}
            old=site("RU",old_ru)+b"".join(others.values())
            baseline.write_bytes(old)
            cases={
                "identical":old,
                "reordered":b"".join(reversed(list(others.values())))+site("RU",old_ru[::-1]),
                "typed coverage":site("RU",[(3,"example.net",b""),(2,"example.com",b"")])+b"".join(others.values()),
                "label boundary":site("RU",[(2,"example.net",b""),(2,"com",b"")])+b"".join(others.values()),
                "protected type":old.replace(others["BLOCK"],site("BLOCK",[(2,"example.org",b"")])),
                "missing category":old.replace(others["YOUTUBE"],b""),
                "extra category":old+site("OTHER",[(3,"example.org",b"")]),
                "replaced category":old.replace(others["YOUTUBE"],site("OTHER",[(3,"example.org",b"")])),
                "raw host":site("RU",[(3,"A.Example.com",b"")])+b"".join(others.values()),
            }
            original=parse_dat(baseline)
            for name,raw in cases.items():
                with self.subTest(case=name):
                    candidate.write_bytes(raw)
                    categories=parse_dat(candidate)
                    lost=delta(original["RU"],categories["RU"])
                    added=delta(categories["RU"],original["RU"])
                    protected=set(categories)==set(original) and all(categories.get(c)==original[c] for c in original if c!="RU")
                    expected=dict(ru_rules=3,ru_lost=len(lost),ru_added=len(added),lost=lost,added=added,
                                  protected_identical=protected,typed_identical=categories==original,
                                  dat_identical=raw==old,sha256=hashlib.sha256(raw).hexdigest())
                    actual=subprocess.check_output([binary,"attribution","row",baseline,candidate],text=True,timeout=15)
                    self.assertEqual(json.loads(actual),expected)
            for raw in (old[:-1],old+others["BLOCK"],old.replace(others["BLOCK"],b""),old+site("OTHER",[(1,"bad",b"")])):
                candidate.write_bytes(raw)
                with self.assertRaises(ValueError):
                    parse_dat(candidate)
                self.assertNotEqual(subprocess.run([binary,"attribution","row",baseline,candidate],capture_output=True,timeout=15).returncode,0)
            baseline.write_bytes(old.replace(others["YOUTUBE"],b""))
            candidate.write_bytes(old)
            self.assertNotEqual(subprocess.run([binary,"attribution","row",baseline,candidate],capture_output=True,timeout=15).returncode,0)
