"""Balanced shards retain exact membership and reject off-plan TSV rows."""
import csv
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from weekly_vpn_partition import POLICY, FIELDS, balanced_batches, planned_batches, verify_batch
from weekly_vpn_plan import BATCH_SIZE


def targets(count):
    return [dict(cohort="weekly_hold",type="full",rule=f"h{i}.example.net",
                 host=f"h{i}.example.net",url=f"https://h{i}.example.net/",
                 markers="",source="fixture") for i in range(count)]


class PartitionTests(unittest.TestCase):
    def test_every_daily_plan_size(self):
        for count in range(81):
            rows=targets(count)
            batches=balanced_batches(rows)
            with self.subTest(count=count):
                self.assertEqual(sum(batches,[]),rows)
                self.assertEqual(len(batches),(count+BATCH_SIZE-1)//BATCH_SIZE)
                if batches:
                    sizes=list(map(len,batches))
                    self.assertLessEqual(max(sizes),BATCH_SIZE)
                    self.assertGreaterEqual(min(sizes),1)
                    self.assertLessEqual(max(sizes)-min(sizes),1)

    def test_expected_sizes(self):
        for count,sizes in ((41,[14,14,13]),(74,[19,19,18,18]),(80,[20]*4)):
            self.assertEqual(list(map(len,balanced_batches(targets(count)))),sizes)

    def test_six_balanced_shards_and_legacy_remain_readable(self):
        rows = targets(34)
        self.assertEqual(list(map(len, planned_batches(dict(targets=rows, batch_count=6, batch_policy=POLICY)))), [6,6,6,6,5,5])
        self.assertEqual(list(map(len, planned_batches(dict(targets=rows, batch_count=2, batch_policy=POLICY)))), [17,17])

    def test_invalid_partition(self):
        rows=targets(41)
        for policy,count in (("unknown",3),(POLICY,2),(POLICY,True)):
            with self.subTest(policy=policy,count=count), self.assertRaises(ValueError):
                planned_batches(dict(targets=rows,batch_count=count,batch_policy=policy))
        with self.assertRaises(ValueError):
            balanced_batches(rows+[rows[0]])
        with self.assertRaises(ValueError):
            balanced_batches(targets(256*BATCH_SIZE+1))

    def test_legacy_and_balanced_exact_reconstruction(self):
        manifest=dict(targets=targets(41),batch_count=3)
        self.assertEqual(list(map(len,planned_batches(manifest))),[20,20,1])
        manifest["batch_policy"]=POLICY
        self.assertEqual(list(map(len,planned_batches(manifest))),[14,14,13])

    def test_tsv_rejects_same_membership_with_changed_order_or_fields(self):
        rows=targets(2)
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"batch-000.tsv"
            def write(items):
                with path.open("w",newline="") as f:
                    writer=csv.DictWriter(f,fieldnames=FIELDS,delimiter="\t")
                    writer.writeheader()
                    writer.writerows(items)
            write(rows)
            self.assertEqual(verify_batch(path,rows),rows)
            for bad in (rows[::-1], [dict(rows[0],url="https://wrong.example/"),rows[1]], rows[:1]):
                write(bad)
                with self.assertRaisesRegex(ValueError,"differs from effective manifest"):
                    verify_batch(path,rows)
