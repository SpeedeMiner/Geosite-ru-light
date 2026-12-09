"""Verify concurrent isolation, deterministic bytes and fail-closed staging."""
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier, Lock
import unittest
from geosite_format_parallel import compile_categories


class FormatParallelTest(unittest.TestCase):
    def test_isolated_parallel_and_sequential(self):
        with TemporaryDirectory() as tmp:
            work=Path(tmp)
            categories={"RU":b"ru","BLOCK":b"block","OTHER":b"other"}
            barrier=Barrier(2)
            seen=[]
            lock=Lock()
            def compile_one(compiler,directory,category,expected):
                with lock:
                    seen.append(directory)
                if directory.parent.name=="primary" and category in {"BLOCK","OTHER"}:
                    barrier.wait(timeout=5)
                (directory/"source").write_bytes(expected)
                (directory/(category+".bin")).write_bytes((directory/"source").read_bytes())
            compile_categories(categories,"fixture",work,compile_one,lambda c:c+".bin",workers=2,compare_sequential=True)
            self.assertEqual(len(set(seen)),6)
            for name,data in categories.items():
                self.assertEqual((work/(name+".bin")).read_bytes(),data)

    def test_reference_mismatch_and_late_error_leave_outputs_unstaged(self):
        for mismatch in (True,False):
            with self.subTest(mismatch=mismatch),TemporaryDirectory() as tmp:
                work=Path(tmp)
                def compile_one(compiler,directory,category,expected):
                    if not mismatch and category=="RU":
                        raise ValueError("late failure")
                    data=expected
                    if mismatch and directory.parent.name=="reference" and category=="RU":
                        data+=b"changed"
                    (directory/(category+".bin")).write_bytes(data)
                with self.assertRaisesRegex(ValueError,"differ from reference" if mismatch else "late failure"):
                    compile_categories({"BLOCK":b"b","RU":b"r"},"fixture",work,compile_one,lambda c:c+".bin",workers=2,compare_sequential=True)
                self.assertEqual(list(work.glob("*.bin")),[])

    def test_invalid_worker_count_rejected_before_launch(self):
        with TemporaryDirectory() as tmp:
            for count in (0,5,True):
                with self.subTest(count=count),self.assertRaisesRegex(ValueError,"workers"):
                    compile_categories({"RU":{}},None,Path(tmp),None,None,workers=count)
