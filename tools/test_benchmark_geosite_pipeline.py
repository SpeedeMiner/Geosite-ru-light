import unittest
from benchmark_geosite_pipeline import summary,equal_outputs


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
