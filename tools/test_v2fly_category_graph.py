import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from v2fly_category_graph import CategoryGraph


class CategoryGraphTest(unittest.TestCase):
    def test_shared_snapshot_and_distinct_include_grammars(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"category-ru").write_text(
                " # comment\ninclude:child # note\ninclude: spaced\n"
                "include:filtered @ru\nINCLUDE:Mixed\nexample.org @ru\n",
                encoding="utf-8")
            graph=CategoryGraph(root)
            original=Path.read_text
            reads=[]
            def counted(path,*args,**kwargs):
                reads.append(path)
                return original(path,*args,**kwargs)
            with patch.object(Path,"read_text",counted):
                entries=graph.entries("category-ru")
                selection=[child for line in entries if (child:=graph.selection_child(line))]
                direct=[child for line in graph.entries("category-ru")
                        if (child:=graph.direct_child(line.split()))]
                self.assertEqual(selection,["child","spaced","Mixed"])
                self.assertEqual(direct,["child","Mixed"])
                self.assertEqual(len(reads),1)
                self.assertIsNone(graph.entries("missing"))
                self.assertIsNone(graph.entries("missing"))

    def test_invalid_utf8_fails_instead_of_joining_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"category-ru").write_bytes(b"example.\xfforg\n")
            with self.assertRaisesRegex(RuntimeError,"failed to read v2fly category"):
                CategoryGraph(root).entries("category-ru")

    def test_selective_and_invalid_includes_not_promoted(self):
        for line in ("include:child @ru","include:child @!ru",
                     "include:../child","include:","include:child/other"):
            with self.subTest(line=line):
                self.assertIsNone(CategoryGraph.selection_child(line))
                self.assertIsNone(CategoryGraph.direct_child(line.split()))
