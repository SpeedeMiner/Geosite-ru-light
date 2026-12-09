"""Local bare-Git tests; no external network or production writes."""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import promotion_transaction_journal as journal
from apply_auto_promotion import state_commit
from routing_assertions import CATEGORIES


class JournalTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.remote = root / "remote.git"
        self.work = root / "work"
        self.bundle = root / "bundle"
        self.bundle.mkdir()
        subprocess.run(["git", "init", "--bare", str(self.remote)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.work.mkdir()
        old = os.getcwd()
        os.chdir(self.work)
        self.addCleanup(os.chdir, old)
        self.git("init", "-b", "main")
        self.git("config", "user.name", "fixture")
        self.git("config", "user.email", "fixture@example.net")
        Path("seed").write_text("base")
        self.git("add", "seed")
        self.git("commit", "-m", "base")
        base = self.git("rev-parse", "HEAD")
        self.git("remote", "add", "origin", str(self.remote))
        self.git("push", "origin", "main")
        source = {"domains": {"fixture.example": {"quarantine_status": "ready_for_promotion"}}}
        tip = state_commit(base, source)
        self.git("push", "origin", tip + ":" + journal.REF)
        names = {"geosite_RU.dat", "geosite_RU.dat.sha256sum", "geosite_RU_categories.txt",
                 "geosite_RU_hydra_appended_categories.txt", "geosite_RU_new_sources.txt",
                 "geosite_srs.sha256sum", "geosite_mrs.sha256sum"}
        names.update(f"geosite_{c}.{fmt}" for c in CATEGORIES for fmt in ("srs", "mrs"))
        for name in names:
            (self.bundle / name).write_bytes(("fixture:" + name).encode())
        dat = journal.digest((self.bundle / "geosite_RU.dat").read_bytes())
        (self.bundle / "geosite_RU.dat.sha256sum").write_text(dat + "  geosite_RU.dat\n")
        seal = "".join(journal.digest((self.bundle / n).read_bytes()) + "  " + n + "\n"
                       for n in sorted(names)).encode()
        (self.bundle / journal.SEAL).write_bytes(seal)
        receipt = dict(schema_version=1, base_main=base, state_tip=tip, dry_run=False,
                       validation="full_build_and_semantic_gate_passed",
                       validated_dat_sha256=dat, validated_bundle_sha256=journal.digest(seal),
                       rolling_sha256="a"*64, cycle_key="2026-12-08",
                       promotions=[{"host": "fixture.example"}], exclusions=[])
        path = Path(journal.RECEIPT_DIR) / (tip + ".json")
        path.parent.mkdir(parents=True)
        raw = journal.canonical(receipt)
        path.write_bytes(raw)
        self.git("add", str(path))
        self.git("commit", "-m", "target main")
        main = self.git("rev-parse", "HEAD")
        target = copy.deepcopy(source)
        target["domains"]["fixture.example"].update(quarantine_status="promoted", applied_commit=main)
        state = state_commit(tip, target)
        self.record = dict(schema_version=1, phase="PREPARED", base_main=base,
                           base_state=tip, target_main=main, target_state=state,
                           bundle_sha256=journal.digest(seal), dat_sha256=dat,
                           rolling_sha256="a"*64, floor_sha256="b"*64,
                           receipt_sha256=journal.digest(raw), cycle="2026-12-08",
                           run_id="123", run_attempt="1", event="schedule")
        self.env = dict(GITHUB_REF=journal.MAIN, GITHUB_SHA=base,
                        GITHUB_EVENT_NAME="schedule", GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1")

    def git(self, *args):
        return subprocess.check_output(["git", *args], text=True, stderr=subprocess.STDOUT).strip()

    def prepare(self):
        with patch.dict(os.environ, self.env):
            return journal.persist_prepared(self.record, self.bundle)

    def refs_unchanged(self):
        self.assertEqual(journal.remote_sha(journal.MAIN), self.record["base_main"])
        self.assertEqual(journal.remote_sha(journal.REF), self.record["base_state"])

    def test_durable_roundtrip_and_idempotent_retry(self):
        tx, commit = self.prepare()
        self.refs_unchanged()
        self.assertEqual(journal.observe(self.record), "PREPARED")
        self.assertEqual(self.prepare(), (tx, commit))
        # A clean clone can obtain both target objects and the exact bundle,
        # even though neither target is published and CI artifacts are gone.
        clone = self.work.parent / "reader"
        self.git("clone", "--no-checkout", "--branch", "main", str(self.remote), str(clone))
        old = os.getcwd()
        try:
            os.chdir(clone)
            self.assertEqual(journal.fetch_record(tx), (commit, self.record))
            for asset in self.bundle.iterdir():
                self.assertEqual(journal.blob(commit, "bundle/" + asset.name), asset.read_bytes())
        finally:
            os.chdir(old)

    def test_partial_and_conflicting_ref_states(self):
        self.prepare()
        self.git("push", "origin", self.record["target_main"] + ":" + journal.MAIN)
        self.assertEqual(journal.observe(self.record), "MAIN_COMMITTED")
        self.git("push", "origin", self.record["target_state"] + ":" + journal.REF)
        self.assertEqual(journal.observe(self.record), "BOTH_COMMITTED_UNVERIFIED")
        values = {journal.MAIN: self.record["base_main"], journal.REF: self.record["target_state"]}
        self.assertEqual(journal.observe(self.record, values.get), "REF_CONFLICT")

    def test_modified_bundle_or_descriptor_cannot_prepare(self):
        dat = self.bundle / "geosite_RU.dat"
        old = dat.read_bytes()
        dat.write_bytes(old + b"tamper")
        with self.assertRaisesRegex(ValueError, "bundle file hash"):
            self.prepare()
        dat.write_bytes(old)
        self.record["receipt_sha256"] = "c"*64
        with self.assertRaisesRegex(ValueError, "receipt hash"):
            self.prepare()
        self.refs_unchanged()
        self.assertFalse(self.git("ls-remote", "origin", journal.PREFIX + "*"))

    def test_untrusted_event_and_stale_refs_cannot_prepare(self):
        with patch.dict(os.environ, dict(self.env, GITHUB_EVENT_NAME="pull_request")):
            with self.assertRaisesRegex(ValueError, "trusted current main"):
                journal.persist_prepared(self.record, self.bundle)
        self.git("push", "origin", self.record["target_main"] + ":" + journal.MAIN)
        with self.assertRaisesRegex(ValueError, "source refs moved"):
            self.prepare()
        self.assertFalse(self.git("ls-remote", "origin", journal.PREFIX + "*"))

    def test_lost_confirmation_retries_same_immutable_record(self):
        with patch.object(journal, "fetch_record", side_effect=RuntimeError("lost confirmation")):
            with self.assertRaisesRegex(RuntimeError, "lost confirmation"):
                self.prepare()
        self.refs_unchanged()
        tx, commit = self.prepare()
        self.assertEqual(journal.fetch_record(tx), (commit, self.record))


if __name__ == "__main__":
    unittest.main()
