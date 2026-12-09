"""Offline storage codec tests, without migration or state writes."""
import copy
import unittest
from domain_verification_codec import encode, decode, compare, canonical, parse, digest, REF_KEY


def fixture():
    snapshot={"repository":"fixture/repo","release_id":1,
              "assets":{"core.txt":{"sha256":"a"*64,"size":123}}}
    domains={}
    for i in range(12):
        host=f"h{i}.example.net"
        cycle=dict(core_snapshot=copy.deepcopy(snapshot),run_id="123")
        domains[host]=dict(domain=host,rule_type="full:",source="external_candidate",
            last_status="ALIVE_RU",quarantine_status="active",last_run_id="123",
            last_asns=["12389","12714"],last_checked_at="2026-12-09T10:00:00+00:00",
            cycle_key="2026-12-09",consecutive_success_cycles=1,
            consecutive_failure_cycles=0,success_receipts=[cycle],
            previous_daily_cycle={"success_receipts":[copy.deepcopy(cycle)]})
    return dict(schema_version=2,domains=domains)


class CodecTests(unittest.TestCase):
    def test_lossless_deduplication_and_no_aliasing(self):
        state=fixture()
        before=canonical(state)
        encoded=encode(state)
        self.assertEqual(len(encoded["core_snapshots"]),1)
        restored=decode(parse(canonical(encoded)))
        self.assertEqual(canonical(restored),before)
        self.assertEqual(canonical(state),before)
        rows=list(restored["domains"].values())
        rows[0]["success_receipts"][0]["core_snapshot"]["release_id"]=2
        self.assertEqual(rows[1]["success_receipts"][0]["core_snapshot"]["release_id"],1)
        self.assertEqual(rows[0]["previous_daily_cycle"]["success_receipts"][0]["core_snapshot"]["release_id"],1)

    def test_snapshot_digest_and_logical_digest_tampering(self):
        encoded=encode(fixture())
        bad=copy.deepcopy(encoded)
        next(iter(bad["core_snapshots"].values()))["release_id"]=999
        with self.assertRaisesRegex(ValueError,"snapshot digest"):
            decode(bad)
        bad=copy.deepcopy(encoded)
        bad["logical_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"logical state digest"):
            decode(bad)

    def test_unknown_unused_and_misplaced_references(self):
        encoded=encode(fixture())
        bad=copy.deepcopy(encoded)
        bad["state"]["domains"]["h0.example.net"]["success_receipts"][0]["core_snapshot"]={REF_KEY:"f"*64}
        with self.assertRaisesRegex(ValueError,"unknown snapshot"):
            decode(bad)
        bad=copy.deepcopy(encoded)
        bad["core_snapshots"][digest({"extra":1})]={"extra":1}
        with self.assertRaisesRegex(ValueError,"unused snapshot"):
            decode(bad)
        bad=copy.deepcopy(encoded)
        bad["state"]["unrelated"]={REF_KEY:next(iter(bad["core_snapshots"]))}
        with self.assertRaisesRegex(ValueError,"reference outside"):
            decode(bad)

    def test_legacy_empty_and_duplicate_json(self):
        state={"schema_version":1,"domains":{}}
        self.assertEqual(decode(encode(state)),state)
        with self.assertRaisesRegex(ValueError,"duplicate JSON key"):
            parse(b'{"x":1,"x":2}')
        with self.assertRaisesRegex(ValueError,"nonfinite"):
            parse(b'{"x":NaN}')

    def test_storage_measurement_is_not_authorization(self):
        stats=compare(fixture())
        self.assertTrue(stats["roundtrip"])
        self.assertFalse(stats["authorization"])
        self.assertGreater(stats["saved_bytes"],0)

    def test_nested_or_reserved_evidence_ref_rejected(self):
        state=fixture()
        row=state["domains"]["h0.example.net"]
        row["success_receipts"][0]["core_snapshot"]["core_snapshot"]={"nested":1}
        with self.assertRaisesRegex(ValueError,"nested core snapshot"):
            encode(state)
        state=fixture()
        state["unrelated"]={REF_KEY:"a"*64}
        with self.assertRaisesRegex(ValueError,"reserved storage reference"):
            encode(state)
