import json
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


    def test_offline_conversion_roundtrip_never_overwrites(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from domain_verification_codec import convert_file, read_state, serialize
        from apply_auto_promotion import digest as promotion_digest
        state=fixture()
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            original=root/"legacy.json"
            compact=root/"compact.json"
            restored=root/"restored.json"
            original.write_bytes(serialize(state))
            before=original.read_bytes()
            result=convert_file(original,compact,compact=True)
            self.assertEqual(result["storage_version"],3)
            self.assertEqual(promotion_digest(read_state(compact.read_bytes())),
                             promotion_digest(state))
            for host,row in state["domains"].items():
                self.assertEqual(promotion_digest(row),
                    promotion_digest(read_state(compact.read_bytes())["domains"][host]))
            convert_file(compact,restored,compact=False)
            self.assertEqual(restored.read_bytes(),before)
            with self.assertRaises(FileExistsError):
                convert_file(compact,original,compact=False)
            self.assertEqual(original.read_bytes(),before)

    def test_pinned_state_storage_byte_parity(self):
        from pathlib import Path
        from hashlib import sha256
        from domain_verification_codec import read_state, serialize
        path = Path(__file__).resolve().parents[1] / "tests/fixtures/p03-state-schema2-2026-12-09.json"
        state = read_state(path.read_bytes())
        self.assertEqual(digest(state), "e289eb33ce7f32180ff62d70dfb81bd66de1fb280f88f48e5bc3ed102e07b3b9")
        compact = serialize(state, version=3)
        self.assertEqual(sha256(compact).hexdigest(), "bd56ff44b71b82aa331ab24dd20047ee645abba8fcd6a47a666697c667139066")
        self.assertEqual(canonical(read_state(compact)), canonical(state))

    def test_storage_does_not_authorize_invalid_logical_state(self):
        from domain_verification_codec import _native_codec
        state = fixture()
        state["domains"]["h0.example.net"]["rule_type"] = "invalid"
        envelope = _native_codec("encode", state)
        with self.assertRaisesRegex(ValueError, "invalid quarantine row"):
            decode(envelope)
        with self.assertRaisesRegex(ValueError, "invalid quarantine row"):
            encode(state)

    def test_git_reader_and_configured_writer_roundtrip(self):
        import os
        from pathlib import Path
        from tempfile import TemporaryDirectory
        import subprocess
        from domain_verification_codec import serialize
        from persist_domain_verification import load_state, STATE
        from apply_auto_promotion import state_commit
        previous=Path.cwd()
        with TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                def git(*args):
                    return subprocess.check_output(["git",*args],text=True,stderr=subprocess.STDOUT).strip()
                git("init","-b","main")
                git("config","user.email","fixture@example.org")
                git("config","user.name","fixture")
                path=Path(STATE)
                path.parent.mkdir()
                state=fixture()
                path.write_bytes(serialize(state))
                git("add",".");git("commit","-m","legacy")
                legacy=git("rev-parse","HEAD")
                path.write_bytes(serialize(state,version=3))
                git("add",".");git("commit","-m","compact")
                compact=git("rev-parse","HEAD")
                self.assertEqual(load_state(legacy),state)
                self.assertEqual(load_state(compact),state)
                with self.assertRaisesRegex(ValueError,"compact State writes disabled"):
                    load_state(compact,allow_compact=False)
                from unittest.mock import patch
                import copy
                updated=copy.deepcopy(state)
                next(iter(updated["domains"].values()))["first_seen_at"]="2026-12-01T00:00:00+00:00"
                for mode, version in (("compact",3),("expanded",2)):
                    with patch.dict(os.environ,{"GEOSITE_STATE_STORAGE":mode}):
                        child=state_commit(compact,updated)
                    self.assertEqual(load_state(child),updated)
                    self.assertEqual(json.loads(git("show",child+":"+STATE))["schema_version"],version)
                self.assertEqual(git("rev-parse","HEAD"),compact)
            finally:
                os.chdir(previous)
