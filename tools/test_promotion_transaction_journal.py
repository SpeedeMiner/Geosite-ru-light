"""Shared local bare-Git fixture for parking fault tests; all 36 journal tests now run in Go
(tools/geosite-delta/journal_orchestrator_test.go).
"""
import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import promotion_transaction_journal as journal
from apply_auto_promotion import state_commit, apply_files, digest as state_digest, LOCAL, APPROVED
from routing_assertions import CATEGORIES


class JournalFixture:
    """Non-TestCase helper mixin borrowed by test_parking_journal_faults.py."""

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
        state_path = Path(journal.STATE)
        state_path.parent.mkdir(parents=True)
        state_path.write_text(json.dumps({"schema_version": 1, "domains": {}}))
        for name in (LOCAL, APPROVED):
            path = Path(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("# seed\n")
        self.git("add", "seed", journal.STATE, LOCAL, APPROVED)
        self.git("commit", "-m", "base")
        base = self.git("rev-parse", "HEAD")
        self.git("remote", "add", "origin", str(self.remote))
        self.git("push", "origin", "main")
        source = {"schema_version": 1, "domains": {"fixture.example": dict(
            domain="fixture.example", rule_type="full:", source="external_candidate",
            quarantine_status="ready_for_promotion", last_status="ALIVE_RU",
            last_run_id="123", last_asns=["12389", "12714"], consecutive_success_cycles=2,
            consecutive_failure_cycles=0, last_week_key="2026-12-07",
            last_checked_at="2026-12-08T09:00:00Z")}}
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
                       rolling_sha256="a" * 64, cycle_key="2026-12-08",
                       state_sha256=state_digest(source), blocked_by_cap=False,
                       previous_cycle_usage={"promotions": 0, "exclusions": 0},
                       promotions=[{"host": "fixture.example", "rule": "full:fixture.example",
                                    "state_row_sha256": state_digest(source["domains"]["fixture.example"])}],
                       exclusions=[])
        path = Path(journal.RECEIPT_DIR) / (tip + ".json")
        path.parent.mkdir(parents=True)
        raw = journal.canonical(receipt)
        path.write_bytes(raw)
        apply_files(Path.cwd(), receipt)
        self.git("add", str(path), LOCAL, APPROVED)
        self.git("commit", "-m", "target main")
        main = self.git("rev-parse", "HEAD")
        target = copy.deepcopy(source)
        target["domains"]["fixture.example"].update(
            quarantine_status="promoted", applied_commit=main,
            applied_at="2026-12-08T09:40:00+00:00")
        state = state_commit(tip, target)
        self.record = dict(schema_version=1, phase="PREPARED", base_main=base,
                           base_state=tip, target_main=main, target_state=state,
                           bundle_sha256=journal.digest(seal), dat_sha256=dat,
                           rolling_sha256="a" * 64, floor_sha256="b" * 64,
                           receipt_sha256=journal.digest(raw), cycle="2026-12-08",
                           run_id="123", run_attempt="1", event="schedule")
        self.env = dict(GITHUB_REF=journal.MAIN, GITHUB_SHA=base,
                        GITHUB_EVENT_NAME="schedule", GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1")

    def git(self, *args):
        return subprocess.check_output(["git", *args], text=True, stderr=subprocess.STDOUT).strip()

    def refs_unchanged(self):
        self.assertEqual(journal.remote_sha(journal.MAIN), self.record["base_main"])
        self.assertEqual(journal.remote_sha(journal.REF), self.record["base_state"])

    def apply_active(self, tx):
        with patch.dict(os.environ, self.env):
            return journal.apply_active(tx)

    def publication_env(self, tx):
        return dict(self.env, GITHUB_SHA=self.record["target_main"],
                    GEOSITE_PROMOTION_TRANSACTION=tx, GEOSITE_ROLLING_ONLY="true",
                    BUNDLE_SHA=self.record["bundle_sha256"],
                    CANDIDATE_SHA=self.record["dat_sha256"],
                    ROLLING_SHA=self.record["rolling_sha256"])

    def scheduled_env(self, sha):
        event = self.work.parent / "schedule-event.json"
        event.write_text(json.dumps({"schedule": "0 0 * * *"}))
        return dict(self.env, GITHUB_SHA=sha, GITHUB_EVENT_NAME="schedule",
                    GITHUB_RUN_ID="456", GITHUB_RUN_ATTEMPT="1",
                    GITHUB_EVENT_PATH=str(event), GITHUB_REPOSITORY="fixture/repo",
                    GITHUB_STEP_SUMMARY=str(self.work.parent / "summary"),
                    GEOSITE_RECOVERY_MODE="true", GEOSITE_SCHEDULE_RECOVERY="true",
                    RECOVERY_TRANSACTION_ID="")

    def recovery_fixture(self):
        from verify_geosite_distribution import CDN, manifest
        candidate = manifest(self.bundle / journal.SEAL, self.record["bundle_sha256"])
        old = dict(candidate)
        old_dat = b"old rolling DAT"
        old["geosite_RU.dat"] = journal.digest(old_dat)
        old_checksum = (old["geosite_RU.dat"] + "  geosite_RU.dat\n").encode()
        old["geosite_RU.dat.sha256sum"] = journal.digest(old_checksum)
        self.git("switch", "--orphan", "fixture-old-release")
        for name in old:
            if CDN.fullmatch(name):
                Path(name).write_bytes(old_dat if name == "geosite_RU.dat"
                                       else (self.bundle / name).read_bytes())
        self.git("add", ".")
        self.git("commit", "-m", "old raw delivery")
        raw = self.git("rev-parse", "HEAD")
        self.git("push", "origin", raw + ":" + journal.RELEASE)
        tag = self.record["base_main"]
        self.git("push", "origin", tag + ":" + journal.ROLLING_TAG)
        self.git("switch", "main")
        metadata = dict(id=123, tag_name="latest-optimized", draft=False, prerelease=False,
                        assets=[dict(name=n, digest="sha256:" + h) for n, h in old.items()])
        receipt_path = Path(journal.RECEIPT_DIR) / (self.record["base_state"] + ".json")
        receipt = json.loads(receipt_path.read_text())
        receipt["rolling_sha256"] = old["geosite_RU.dat"]
        receipt_path.write_bytes(journal.canonical(receipt))
        self.git("add", str(receipt_path))
        self.git("commit", "--amend", "--no-edit")
        main = self.git("rev-parse", "HEAD")
        target = json.loads(journal.blob(self.record["target_state"], journal.STATE))
        target["domains"]["fixture.example"]["applied_commit"] = main
        state = state_commit(self.record["base_state"], target)
        self.record.update(schema_version=2, rolling_sha256=old["geosite_RU.dat"],
                           target_main=main, target_state=state,
                           receipt_sha256=journal.digest(receipt_path.read_bytes()))
        with patch.object(journal, "release_metadata", return_value=metadata):
            baseline = journal.capture_baseline(old["geosite_RU.dat"], repo="fixture/repo")
        self.record["release_baseline"] = baseline
        return candidate, metadata, tag, raw


class JournalGoCLISmokeTest(JournalFixture, unittest.TestCase):
    def test_cli_guard_and_go_authorize_idle(self):
        script = Path(__file__).resolve().parent / "promotion_transaction_journal.py"
        res = subprocess.run(["python3", str(script), "guard"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("no active transaction", res.stdout)
        res2 = subprocess.run(["python3", str(script), "authorize-publication", str(self.bundle)],
                              capture_output=True, text=True)
        self.assertEqual(res2.returncode, 0, res2.stderr)
        self.assertIn("publication authorized", res2.stdout)


class JournalOrchestratorAdapterTest(unittest.TestCase):
    def test_production_wrappers_use_native_transaction_commands(self):
        from types import SimpleNamespace
        binary = Path("/tmp/geosite-delta")
        baseline = {"release_id": 7, "tag_commit": "a" * 40, "release_commit": "b" * 40, "assets": {}}
        responses = [
            json.dumps(baseline).encode(),
            b'{"transaction_id":"' + b"c" * 64 + b'","journal_commit":"' + b"d" * 40 + b'"}',
            b'{"target_main":"' + b"e" * 40 + b'","target_state":"' + b"f" * 40 + b'"}',
            b"g" * 40 + b"\n",
        ]
        calls = []

        def run(args, **kwargs):
            calls.append((args, kwargs))
            return SimpleNamespace(returncode=0, stdout=responses.pop(0), stderr=b"")

        with patch("locked_geosite_inputs.locked_cli", return_value=(None, binary)), \
             patch.object(journal.subprocess, "run", side_effect=run):
            self.assertEqual(journal.orchestrator_capture_baseline("1" * 64), baseline)
            record = {"phase": "PREPARED", "run_id": "123"}
            tx, commit = journal.orchestrator_persist_prepared(record, Path("bundle"), activate=True)
            self.assertEqual((tx, commit), ("c" * 64, "d" * 40))
            self.assertEqual(journal.orchestrator_apply_active(tx), ("e" * 40, "f" * 40))
            self.assertEqual(journal.orchestrator_complete_active(tx, Path("bundle")), "g" * 40)

        self.assertEqual([call[0][2:] for call in calls], [
            ["capture-baseline", "1" * 64],
            ["prepare", "--activate=true", "bundle"],
            ["apply-active", "c" * 64],
            ["complete-active", "c" * 64, "bundle"],
        ])
        self.assertEqual(json.loads(calls[1][1]["input"]), record)
        self.assertTrue(all(call[1]["capture_output"] for call in calls))

    def test_native_transport_failures_remain_retryable_errors(self):
        from types import SimpleNamespace
        with patch("locked_geosite_inputs.locked_cli", return_value=(None, Path("/tmp/geosite-delta"))), \
             patch.object(journal.subprocess, "run", return_value=SimpleNamespace(
                 returncode=1, stdout=b"", stderr=b"ERROR: git push failed: remote unavailable")):
            with self.assertRaisesRegex(RuntimeError, "git push failed"):
                journal._orchestrator_cli("apply-active", "a" * 64)


if __name__ == "__main__":
    unittest.main()
