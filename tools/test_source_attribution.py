import unittest
from audit_source_attribution import covered,delta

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
                baseline.write_bytes(b"control")
                (root/"filter").write_bytes(b"fixture binary")
                (root/"delta").write_bytes(b"fixture comparator")
                inputs=[]
                for name in audit.DAT_NAMES+audit.TEXT_NAMES:
                    if name!="digne":
                        p=root/(name+".source")
                        p.write_bytes(name.encode())
                        inputs.append(Source(name,"https://example.org/"+name,p,1))
                categories={name:{"domain":["example.org"]} for name in audit.CATEGORIES}
                seen=set()
                lock=Lock()
                barrier=Barrier(2)
                def fake_run(args,**kwargs):
                    if args[1:3]==["attribution", "inputs"]:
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
                        output.write_bytes(b"control" if directory.name in ("control","digne") else directory.name.encode())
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
                        patch.object(audit,"parse_dat",return_value=categories), \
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
                            Path(args[-1]).write_bytes(b"different bytes")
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
