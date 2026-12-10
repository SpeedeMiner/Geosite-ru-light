import unittest
from benchmark_geosite_pipeline import summary,equal_outputs,validate_baseline,POLICY_PATHS
from unittest.mock import patch
from pathlib import Path


class BenchmarkTest(unittest.TestCase):
    def test_nearest_rank_and_median(self):
        result=summary(list(range(10,0,-1)))
        self.assertEqual(result,dict(n=10,p50=5.5,p95=10,min=1,max=10))

    def test_bad_samples_fail(self):
        for rows in ([1]*9,[1]*9+[0],[1]*9+[float("nan")],[1]*9+[float("inf")]):
            with self.subTest(rows=rows),self.assertRaises(ValueError):
                summary(rows)

    def test_output_equality_includes_all_names_and_hashes(self):
        equal_outputs({"dat":"abc"},{"dat":"abc"})
        for rows in ({},{"dat":"def"},{"dat":"abc","extra":"def"}):
            with self.subTest(rows=rows),self.assertRaisesRegex(ValueError,"output mismatch"):
                equal_outputs({"dat":"abc"},rows)

    def test_baseline_exact_merge_parent_and_policy_equality(self):
        base="a"*40
        head="b"*40
        other="c"*40
        with patch("benchmark_geosite_pipeline.git",side_effect=[base,base+" "+other,""]) as git:
            validate_baseline(Path("."),base,head)
            self.assertEqual(git.call_args.args, (Path("."),"diff","--name-only",base,head,"--",*POLICY_PATHS))
        with patch("benchmark_geosite_pipeline.git",side_effect=[base,other+" "+base]):
            with self.assertRaisesRegex(ValueError,"first parent"):
                validate_baseline(Path("."),base,head)
        with patch("benchmark_geosite_pipeline.git",side_effect=[base,base+" "+other,"internal/ruretired/parked.go"]):
            with self.assertRaisesRegex(ValueError,"policy inputs differ"):
                validate_baseline(Path("."),base,head)
        with self.assertRaisesRegex(ValueError,"invalid benchmark base SHA"):
            validate_baseline(Path("."),"main",head)
