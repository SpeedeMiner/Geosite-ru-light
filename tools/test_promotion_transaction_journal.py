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
from apply_auto_promotion import state_commit,apply_files,digest as state_digest,LOCAL,APPROVED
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
        state_path=Path(journal.STATE)
        state_path.parent.mkdir(parents=True)
        state_path.write_text(json.dumps({"schema_version":1,"domains":{}}))
        for name in (LOCAL,APPROVED):
            path=Path(name)
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text("# seed\n")
        self.git("add", "seed", journal.STATE, LOCAL, APPROVED)
        self.git("commit", "-m", "base")
        base = self.git("rev-parse", "HEAD")
        self.git("remote", "add", "origin", str(self.remote))
        self.git("push", "origin", "main")
        source = {"schema_version":1,"domains":{"fixture.example":dict(
            domain="fixture.example",rule_type="full:",source="external_candidate",
            quarantine_status="ready_for_promotion",last_status="ALIVE_RU",
            last_run_id="123",last_asns=["12389","12714"],consecutive_success_cycles=2,
            consecutive_failure_cycles=0,last_week_key="2026-12-07",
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
                       rolling_sha256="a"*64, cycle_key="2026-12-08",
                       state_sha256=state_digest(source),blocked_by_cap=False,
                       previous_cycle_usage={"promotions":0,"exclusions":0},
                       promotions=[{"host": "fixture.example","rule":"full:fixture.example",
                                    "state_row_sha256":state_digest(source["domains"]["fixture.example"])}],
                       exclusions=[])
        path = Path(journal.RECEIPT_DIR) / (tip + ".json")
        path.parent.mkdir(parents=True)
        raw = journal.canonical(receipt)
        path.write_bytes(raw)
        apply_files(Path.cwd(),receipt)
        self.git("add", str(path),LOCAL,APPROVED)
        self.git("commit", "-m", "target main")
        main = self.git("rev-parse", "HEAD")
        target = copy.deepcopy(source)
        target["domains"]["fixture.example"].update(quarantine_status="promoted", applied_commit=main,
            applied_at="2026-12-08T09:40:00+00:00")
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

    def activate(self):
        with patch.dict(os.environ, self.env):
            return journal.persist_prepared(self.record, self.bundle, activate=True)

    def apply_active(self, tx):
        with patch.dict(os.environ, self.env):
            return journal.apply_active(tx)

    def test_active_guard_and_atomic_apply(self):
        journal.require_idle()
        tx, commit = self.activate()
        self.refs_unchanged()
        self.assertEqual(journal.read_active(), (tx, commit, self.record))
        self.assertEqual(self.activate(), (tx, commit))
        with self.assertRaisesRegex(ValueError, "unfinished promotion"):
            journal.require_idle()
        with patch.dict(os.environ, dict(self.env, GITHUB_RUN_ATTEMPT="2")):
            with self.assertRaisesRegex(ValueError, "exact trusted initiating run"):
                journal.apply_active(tx)
        self.refs_unchanged()
        self.assertEqual(self.apply_active(tx),
                         (self.record["target_main"], self.record["target_state"]))
        self.assertEqual(journal.observe(self.record), "BOTH_COMMITTED_UNVERIFIED")
        self.assertEqual(journal.remote_sha(journal.ACTIVE), commit)
        with self.assertRaisesRegex(ValueError, "unfinished promotion"):
            journal.require_idle()
        with self.assertRaisesRegex(ValueError, "no longer match"):
            self.apply_active(tx)

    def test_atomic_ref_update_rejected_by_one_ref_hook(self):
        tx, commit = self.activate()
        hook = self.remote / "hooks" / "update"
        hook.write_text("#!/bin/sh\n[ \"$1\" != '" + journal.REF + "' ]\n")
        hook.chmod(0o700)
        with self.assertRaisesRegex(RuntimeError, "git push failed"):
            self.apply_active(tx)
        self.refs_unchanged()
        self.assertEqual(journal.remote_sha(journal.ACTIVE), commit)
        hook.unlink()
        self.assertEqual(self.apply_active(tx),
                         (self.record["target_main"], self.record["target_state"]))

    def test_atomic_activation_failure_does_not_create_partial_journal(self):
        hook = self.remote / "hooks" / "update"
        hook.write_text("#!/bin/sh\n[ \"$1\" != '" + journal.ACTIVE + "' ]\n")
        hook.chmod(0o700)
        with self.assertRaisesRegex(RuntimeError, "git push failed"):
            self.activate()
        self.refs_unchanged()
        journal.require_idle()
        self.assertIsNone(journal.remote_sha(journal.PREFIX + journal.identity(self.record)))

    def test_second_activation_blocked_and_bad_pointer_fails_closed(self):
        tx, commit = self.activate()
        other = dict(self.record, run_attempt="2")
        with patch.dict(os.environ, dict(self.env, GITHUB_RUN_ATTEMPT="2")):
            with self.assertRaisesRegex(ValueError, "unfinished promotion"):
                journal.persist_prepared(other, self.bundle, activate=True)
        self.assertIsNone(journal.remote_sha(journal.PREFIX + journal.identity(other)))
        self.assertEqual(journal.remote_sha(journal.ACTIVE), commit)
        # Simulate corruption by a privileged external writer, not by the journal.
        self.git("push", "--force", "origin", self.record["base_main"] + ":" + journal.ACTIVE)
        with self.assertRaisesRegex(ValueError, "unfinished promotion"):
            journal.require_idle()
        with self.assertRaises((RuntimeError, ValueError)):
            journal.read_active()
        self.refs_unchanged()

    def test_activation_lost_confirmation_preserves_lock(self):
        with patch.object(journal, "fetch_record", side_effect=RuntimeError("lost confirmation")):
            with self.assertRaisesRegex(RuntimeError, "lost confirmation"):
                self.activate()
        self.refs_unchanged()
        self.assertIsNotNone(journal.remote_sha(journal.ACTIVE))
        tx, commit = self.activate()
        self.assertEqual(journal.read_active(), (tx, commit, self.record))

    def publication_env(self, tx):
        return dict(self.env, GITHUB_SHA=self.record["target_main"],
                    GEOSITE_PROMOTION_TRANSACTION=tx, GEOSITE_ROLLING_ONLY="true",
                    BUNDLE_SHA=self.record["bundle_sha256"],
                    CANDIDATE_SHA=self.record["dat_sha256"],
                    ROLLING_SHA=self.record["rolling_sha256"])

    def test_only_exact_active_rolling_bundle_is_authorized(self):
        tx, commit = self.activate()
        env = self.publication_env(tx)
        with self.assertRaisesRegex(ValueError, "both exact target refs"):
            journal.authorize_publication(self.bundle, env)
        self.apply_active(tx)
        self.assertEqual(journal.authorize_publication(self.bundle, env),
                         (tx, commit, self.record))
        for key, value in (("GITHUB_RUN_ATTEMPT", "2"),
                           ("GEOSITE_ROLLING_ONLY", "false"),
                           ("GITHUB_SHA", self.record["base_main"]),
                           ("BUNDLE_SHA", "c"*64)):
            with self.subTest(key=key):
                with self.assertRaisesRegex(ValueError, "publication identity"):
                    journal.authorize_publication(self.bundle, dict(env, **{key: value}))
        with self.assertRaisesRegex(ValueError, "unfinished promotion"):
            journal.authorize_publication(self.bundle, {})
        asset = self.bundle / "geosite_RU.dat"
        asset.write_bytes(asset.read_bytes() + b"bad")
        with self.assertRaisesRegex(ValueError, "bundle file hash"):
            journal.authorize_publication(self.bundle, env)

    def prepare_delivery(self):
        tx, commit = self.activate()
        self.apply_active(tx)
        from verify_geosite_distribution import CDN
        self.git("switch", "--orphan", "fixture-release")
        for path in self.bundle.iterdir():
            if CDN.fullmatch(path.name):
                Path(path.name).write_bytes(path.read_bytes())
        self.git("add", ".")
        self.git("commit", "-m", "fixture delivery")
        raw_commit = self.git("rev-parse", "HEAD")
        self.git("push", "origin", raw_commit + ":" + journal.RELEASE)
        self.git("push", "origin", self.record["target_main"] + ":" + journal.ROLLING_TAG)
        self.git("switch", "main")
        metadata = dict(id=1, tag_name="latest-optimized", draft=False, prerelease=False,
                        body="- Source commit: ["+chr(96)+self.record["target_main"]+chr(96)+"]\n"
                             "- DAT SHA-256: "+chr(96)+self.record["dat_sha256"]+chr(96),
                        assets=[dict(name=p.name, digest="sha256:"+journal.digest(p.read_bytes()))
                                for p in self.bundle.iterdir() if p.name != journal.SEAL])
        return tx, commit, raw_commit, metadata

    def complete_fixture(self, tx, metadata, counts):
        real = subprocess.check_output
        def call(args, *a, **kw):
            if args[0] == "gh":
                return json.dumps(metadata)
            return real(args, *a, **kw)
        with patch.dict(os.environ, dict(self.env, GITHUB_REPOSITORY="fixture/repo",
                                         GITHUB_STEP_SUMMARY=str(self.work.parent/"summary"))), \
                patch.object(journal.subprocess, "check_output", side_effect=call), \
                patch.object(journal, "verify_distribution", return_value=counts):
            return journal.complete_active(tx, self.bundle)

    def test_delivery_completion_requires_all_channels_and_is_atomic(self):
        tx, commit, raw, metadata = self.prepare_delivery()
        with self.assertRaisesRegex(ValueError, "incomplete delivery"):
            self.complete_fixture(tx, metadata, {"release":43,"cdn":37})
        self.assertEqual(journal.remote_sha(journal.ACTIVE), commit)
        self.assertIsNone(journal.remote_sha(journal.COMPLETED + tx))
        hook = self.remote / "hooks" / "update"
        hook.write_text("#!/bin/sh\n[ \"$1\" != '" + journal.ACTIVE + "' ]\n")
        hook.chmod(0o700)
        with self.assertRaisesRegex(RuntimeError, "git push failed"):
            self.complete_fixture(tx, metadata, {"release":43,"cdn":38})
        self.assertEqual(journal.remote_sha(journal.ACTIVE), commit)
        self.assertIsNone(journal.remote_sha(journal.COMPLETED + tx))
        hook.unlink()
        done = self.complete_fixture(tx, metadata, {"release":43,"cdn":38})
        journal.require_idle()
        self.assertEqual(journal.remote_sha(journal.COMPLETED + tx), done)
        proof = json.loads(journal.blob(done, "delivery.json"))
        self.assertEqual(proof["downloads"], {"release":43,"cdn":38})
        self.assertEqual(proof["journal_commit"], commit)
        self.assertEqual(proof["release_commit"], raw)
        self.assertEqual(journal.remote_sha(journal.PREFIX+tx), commit)

    def test_delivery_metadata_mismatch_preserves_lock(self):
        tx, commit, _, metadata = self.prepare_delivery()
        metadata["assets"][0]["digest"] = "sha256:" + "0"*64
        with self.assertRaisesRegex(ValueError, "rolling asset digest mismatch"):
            self.complete_fixture(tx, metadata, {"release":43,"cdn":38})
        self.assertEqual(journal.remote_sha(journal.ACTIVE), commit)
        self.assertIsNone(journal.remote_sha(journal.COMPLETED+tx))

    def test_restore_exact_bundle_from_journal_without_original_directory(self):
        tx, commit = self.prepare()
        expected = {p.name: p.read_bytes() for p in self.bundle.iterdir()}
        import shutil
        shutil.rmtree(self.bundle)
        restored = self.work.parent / "restored"
        self.assertEqual(journal.restore_bundle(commit, tx, restored), self.record)
        self.assertEqual({p.name:p.read_bytes() for p in restored.iterdir()}, expected)
        with self.assertRaisesRegex(ValueError, "destination already exists"):
            journal.restore_bundle(commit, tx, restored)
        self.refs_unchanged()

    def recovery_fixture(self):
        from verify_geosite_distribution import CDN, manifest
        candidate = manifest(self.bundle/journal.SEAL,self.record["bundle_sha256"])
        old = dict(candidate)
        old_dat = b"old rolling DAT"
        old["geosite_RU.dat"] = journal.digest(old_dat)
        old_checksum = (old["geosite_RU.dat"]+"  geosite_RU.dat\n").encode()
        old["geosite_RU.dat.sha256sum"] = journal.digest(old_checksum)
        # A real independent release tree contains exactly the old runtime bytes.
        self.git("switch","--orphan","fixture-old-release")
        for name in old:
            if CDN.fullmatch(name):
                Path(name).write_bytes(old_dat if name=="geosite_RU.dat"
                                       else (self.bundle/name).read_bytes())
        self.git("add",".")
        self.git("commit","-m","old raw delivery")
        raw = self.git("rev-parse","HEAD")
        self.git("push","origin",raw+":"+journal.RELEASE)
        tag = self.record["base_main"]
        self.git("push","origin",tag+":"+journal.ROLLING_TAG)
        self.git("switch","main")
        metadata = dict(id=123,tag_name="latest-optimized",draft=False,prerelease=False,
                        assets=[dict(name=n,digest="sha256:"+h) for n,h in old.items()])
        # The original fixture used an abstract rolling hash. Amend only the
        # local test target receipt before it has been published.
        receipt_path=Path(journal.RECEIPT_DIR)/(self.record["base_state"]+".json")
        receipt=json.loads(receipt_path.read_text())
        receipt["rolling_sha256"]=old["geosite_RU.dat"]
        receipt_path.write_bytes(journal.canonical(receipt))
        self.git("add",str(receipt_path))
        self.git("commit","--amend","--no-edit")
        main=self.git("rev-parse","HEAD")
        target=json.loads(journal.blob(self.record["target_state"],journal.STATE))
        target["domains"]["fixture.example"]["applied_commit"]=main
        state=state_commit(self.record["base_state"],target)
        self.record.update(schema_version=2,rolling_sha256=old["geosite_RU.dat"],
                           target_main=main,target_state=state,
                           receipt_sha256=journal.digest(receipt_path.read_bytes()))
        with patch.object(journal,"release_metadata",return_value=metadata):
            baseline=journal.capture_baseline(old["geosite_RU.dat"],repo="fixture/repo")
        self.record["release_baseline"]=baseline
        return candidate, metadata, tag, raw

    def activate_recovery_fixture(self, metadata):
        with patch.dict(os.environ,dict(self.env,GITHUB_REPOSITORY="fixture/repo")), \
                patch.object(journal,"release_metadata",return_value=metadata):
            return journal.persist_prepared(self.record,self.bundle,activate=True)

    def test_missing_dat_and_mixed_assets_are_classified_not_published(self):
        candidate, metadata, tag, raw = self.recovery_fixture()
        tx, commit = self.activate_recovery_fixture(metadata)
        self.apply_active(tx)
        # Simulate partial publication after the exact raw branch update.
        self.git("switch","fixture-old-release")
        Path("geosite_RU.dat").write_bytes((self.bundle/"geosite_RU.dat").read_bytes())
        self.git("add","geosite_RU.dat")
        self.git("commit","-m","candidate runtime")
        raw=self.git("rev-parse","HEAD")
        self.git("push","origin",raw+":"+journal.RELEASE)
        self.git("switch","main")
        partial=copy.deepcopy(metadata)
        partial["assets"]=[x for x in partial["assets"] if x["name"]!="geosite_RU.dat"]
        destination=self.work.parent/"restored"
        with patch.dict(os.environ,{"GITHUB_REPOSITORY":"fixture/repo"}), \
                patch.object(journal,"release_metadata",return_value=partial):
            result=journal.recovery_preflight(tx,destination)
        self.assertTrue(result["dat_missing"])
        self.assertEqual(result["missing"],["geosite_RU.dat"])
        self.assertEqual(result["replace"],["geosite_RU.dat.sha256sum"])
        self.assertEqual(result["release_commit"],raw)
        self.assertEqual(journal.bundle_bytes(destination,self.record),
                         journal.bundle_bytes(self.bundle,self.record))
        self.assertEqual(journal.remote_sha(journal.ACTIVE),commit)
        self.assertIsNone(journal.remote_sha(journal.COMPLETED+tx))

    def test_third_version_wrong_tag_and_wrong_release_id_fail_closed(self):
        candidate, metadata, tag, raw = self.recovery_fixture()
        for key in ("unknown_digest","duplicate","null_digest","unexpected_name","release_id"):
            bad=copy.deepcopy(metadata)
            if key=="unknown_digest":
                bad["assets"][0]["digest"]="sha256:"+"f"*64
            elif key=="duplicate":
                bad["assets"].append(bad["assets"][0])
            elif key=="null_digest":
                bad["assets"][0]["digest"]=None
            elif key=="unexpected_name":
                bad["assets"].append(dict(name="unexpected.zip",digest="sha256:"+"a"*64))
            else:
                bad["id"]+=1
            with self.subTest(key=key),self.assertRaises(ValueError):
                journal.classify_release(self.record,candidate,bad,tag,raw)
        with self.assertRaisesRegex(ValueError,"rolling tag conflict"):
            journal.classify_release(self.record,candidate,metadata,"f"*40,raw)
        with self.assertRaisesRegex(ValueError,"does not descend directly"):
            journal.classify_release(self.record,candidate,metadata,tag,self.record["target_main"])
        self.refs_unchanged()

    def test_baseline_rechecked_before_active_journal_push(self):
        _,metadata,_,_=self.recovery_fixture()
        bad=dict(metadata,id=metadata["id"]+1)
        with patch.dict(os.environ,dict(self.env,GITHUB_REPOSITORY="fixture/repo")), \
                patch.object(journal,"release_metadata",return_value=bad):
            with self.assertRaisesRegex(ValueError,"release changed before journal push"):
                journal.persist_prepared(self.record,self.bundle,activate=True)
        self.refs_unchanged()
        self.assertIsNone(journal.remote_sha(journal.ACTIVE))

    def test_historical_journal_cannot_authorize_recovery(self):
        tx,commit=self.activate()
        self.apply_active(tx)
        with self.assertRaisesRegex(ValueError,"baseline mismatch"):
            journal.recovery_preflight(tx,self.work.parent/"restored")
        self.assertEqual(journal.remote_sha(journal.ACTIVE),commit)

    def recovery_env(self, tx):
        event = self.work.parent/"event.json"
        event.write_text(json.dumps({"inputs":{"recovery_transaction":tx,
                                               "full_weekly_run":"false",
                                               "promotion_publish_only":"false"}}))
        return dict(self.publication_env(tx), GEOSITE_RECOVERY_MODE="true",
                    GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_RUN_ID="456",
                    GITHUB_RUN_ATTEMPT="2",GITHUB_EVENT_PATH=str(event),
                    GITHUB_REPOSITORY="fixture/repo",
                    GITHUB_STEP_SUMMARY=str(self.work.parent/"summary"))

    def test_origin_ready_requires_exact_tag_assets_runtime_and_notes(self):
        candidate, metadata, tag, raw = self.recovery_fixture()
        snapshot = dict(missing=[], replace=[], obsolete=[], tag_commit=self.record["target_main"],
                        release_commit="f"*40)
        metadata["body"] = "- Source commit: [`" + self.record["target_main"] + "`]\n- DAT SHA-256: `" + self.record["dat_sha256"] + "`"
        self.assertTrue(journal.origin_ready(self.record, candidate, metadata, snapshot))
        for key, value in (("missing", ["geosite_RU.dat"]), ("replace", ["geosite_RU.dat"]),
                           ("obsolete", ["geosite_OLD.srs"]), ("tag_commit", tag),
                           ("release_commit", raw)):
            with self.subTest(key=key):
                self.assertFalse(journal.origin_ready(self.record, candidate, metadata, dict(snapshot, **{key:value})))
        self.assertFalse(journal.origin_ready(self.record, candidate, dict(metadata, body="old"), snapshot))

    def test_cdn_only_retry_does_not_republish_or_accept_partial_delivery(self):
        with patch.object(journal, "recovery_check", return_value={"origin_ready":True}) as check, \
                patch.object(journal.subprocess, "run") as publisher, \
                patch.object(journal, "complete_active", side_effect=SystemExit(1)) as complete:
            with self.assertRaises(SystemExit):
                journal.resume_delivery("tx", self.bundle, self.work, {})
            publisher.assert_not_called()
            complete.assert_called_once_with("tx", self.bundle)
            check.assert_called_once_with(self.bundle, env={})

    def test_origin_repair_requires_verified_recheck_before_completion(self):
        with patch.object(journal, "recovery_check", side_effect=[{"origin_ready":False},{"origin_ready":False}]), \
                patch.object(journal.subprocess, "run") as publisher, \
                patch.object(journal, "complete_active") as complete:
            with self.assertRaisesRegex(ValueError, "origin not ready"):
                journal.resume_delivery("tx", self.bundle, self.work, {})
            publisher.assert_called_once()
            complete.assert_not_called()
        with patch.object(journal, "recovery_check", side_effect=[{"origin_ready":False},{"origin_ready":True}]), \
                patch.object(journal.subprocess, "run") as publisher, \
                patch.object(journal, "complete_active", return_value="done") as complete:
            self.assertEqual(journal.resume_delivery("tx", self.bundle, self.work, {}), "done")
            publisher.assert_called_once()
            complete.assert_called_once_with("tx", self.bundle)

    def test_recovery_cross_run_requires_exact_dispatch_and_committed_refs(self):
        _, metadata, _, raw = self.recovery_fixture()
        tx, commit = self.activate_recovery_fixture(metadata)
        env = self.recovery_env(tx)
        with self.assertRaisesRegex(ValueError,"both exact target refs"):
            journal.authorize_publication(self.bundle,env)
        self.apply_active(tx)
        for key,value in (("GITHUB_EVENT_NAME","pull_request"),
                          ("GITHUB_REF","refs/heads/topic"),
                          ("GITHUB_SHA",self.record["base_main"]),
                          ("GEOSITE_RECOVERY_MODE","false"),
                          ("GITHUB_RUN_ID","bad")):
            with self.subTest(key=key),self.assertRaises(ValueError):
                journal.authorize_publication(self.bundle,dict(env,**{key:value}))
        event=Path(env["GITHUB_EVENT_PATH"])
        original=event.read_text()
        for key,value in (("recovery_transaction","f"*64),("full_weekly_run","true"),
                          ("promotion_publish_only","true")):
            data=json.loads(original);data["inputs"][key]=value
            event.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError,"exclusive recovery"):
                journal.authorize_publication(self.bundle,env)
        event.write_text(original)
        partial=copy.deepcopy(metadata)
        partial["assets"]=[a for a in partial["assets"] if a["name"]!="geosite_RU.dat"]
        supplied=self.work.parent/"metadata.json"
        supplied.write_text(json.dumps(partial))
        with patch.object(journal,"release_metadata",return_value=partial):
            result=journal.recovery_check(self.bundle,supplied,env)
            self.assertTrue(result["dat_missing"])
            self.assertEqual(result["release_commit"],raw)
            supplied.write_text(json.dumps(metadata))
            with self.assertRaisesRegex(ValueError,"publisher release snapshot changed"):
                journal.recovery_check(self.bundle,supplied,env)
        self.assertEqual(journal.remote_sha(journal.ACTIVE),commit)

    def test_normal_v2_completion_repairs_changed_cdn_and_keeps_lock_on_failure(self):
        _, metadata, _, raw = self.recovery_fixture()
        tx, commit = self.activate_recovery_fixture(metadata)
        self.apply_active(tx)
        snapshot = dict(release_id=metadata["id"], release_commit=raw,
                        tag_commit=self.record["target_main"])
        env = dict(self.env, GITHUB_REPOSITORY="fixture/repo",
                   GITHUB_STEP_SUMMARY=str(self.work.parent/"summary"),
                   GEOSITE_RECOVERY_MODE="false")
        with patch.dict(os.environ, env), \
                patch.object(journal,"delivery_snapshot",return_value=snapshot), \
                patch.object(journal,"verify_distribution",return_value={"release":43,"cdn":37}) as verify:
            with self.assertRaisesRegex(ValueError,"incomplete delivery"):
                journal.complete_active(tx,self.bundle)
            self.assertTrue(verify.call_args.kwargs["repair_cdn"])
            self.assertEqual(verify.call_args.kwargs["repair_baseline"],
                             self.record["release_baseline"]["assets"])
        self.assertEqual(journal.remote_sha(journal.ACTIVE),commit)
        self.assertIsNone(journal.remote_sha(journal.COMPLETED+tx))

    def test_recovery_completion_records_new_run_and_retains_lock_on_failed_delivery(self):
        _, metadata, _, raw = self.recovery_fixture()
        tx, commit = self.activate_recovery_fixture(metadata)
        self.apply_active(tx)
        # GitHub/CDN transport is mocked, not the journal or completion Git writes.
        self.git("push","--force","origin",self.record["target_main"]+":"+journal.ROLLING_TAG)
        snapshot=dict(release_id=metadata["id"],release_commit=raw,
                      tag_commit=self.record["target_main"])
        with patch.dict(os.environ,self.recovery_env(tx)), \
                patch.object(journal,"delivery_snapshot",return_value=snapshot), \
                patch.object(journal,"verify_distribution",return_value={"release":43,"cdn":37}):
            with self.assertRaisesRegex(ValueError,"incomplete delivery"):
                journal.complete_active(tx,self.bundle)
        self.assertEqual(journal.remote_sha(journal.ACTIVE),commit)
        self.assertIsNone(journal.remote_sha(journal.COMPLETED+tx))
        with patch.dict(os.environ,self.recovery_env(tx)), \
                patch.object(journal,"delivery_snapshot",return_value=snapshot), \
                patch.object(journal,"verify_distribution",return_value={"release":43,"cdn":38}) as verify:
            done=journal.complete_active(tx,self.bundle)
            self.assertTrue(verify.call_args.kwargs["repair_cdn"])
            self.assertIsNone(verify.call_args.kwargs["repair_baseline"])
        proof=json.loads(journal.blob(done,"delivery.json"))
        self.assertEqual(proof["run_id"],self.record["run_id"])
        self.assertEqual(proof["recovery_run_id"],"456")
        self.assertEqual(proof["recovery_run_attempt"],"2")
        journal.require_idle()

    def test_prepared_recovery_requires_base_dispatch_and_unchanged_release(self):
        _, metadata, _, _ = self.recovery_fixture()
        tx, commit = self.activate_recovery_fixture(metadata)
        env = self.recovery_env(tx)
        with patch.dict(os.environ, env):
            with self.assertRaisesRegex(ValueError,"exact main dispatch"):
                journal.resume_prepared(tx,commit,self.record)
        env["GITHUB_SHA"] = self.record["base_main"]
        changed = dict(self.record["release_baseline"], release_id=999)
        with patch.dict(os.environ,env), \
                patch.object(journal,"capture_baseline",return_value=changed):
            with self.assertRaisesRegex(ValueError,"release baseline changed"):
                journal.resume_prepared(tx,commit,self.record)
        self.refs_unchanged()
        with patch.dict(os.environ,env), \
                patch.object(journal,"release_metadata",return_value=metadata):
            self.assertEqual(journal.resume_prepared(tx,commit,self.record),
                             (self.record["target_main"],self.record["target_state"]))
        self.assertEqual(journal.observe(self.record),"BOTH_COMMITTED_UNVERIFIED")
        self.assertEqual(journal.remote_sha(journal.ACTIVE),commit)
        self.assertIsNone(journal.remote_sha(journal.COMPLETED+tx))

    def test_completed_acknowledgment_is_read_only_and_checks_delivery_again(self):
        _, metadata, _, raw = self.recovery_fixture()
        tx, commit = self.activate_recovery_fixture(metadata)
        self.apply_active(tx)
        self.git("push","--force","origin",self.record["target_main"]+":"+journal.ROLLING_TAG)
        snapshot=dict(release_id=metadata["id"],release_commit=raw,
                      tag_commit=self.record["target_main"])
        with patch.dict(os.environ,self.recovery_env(tx)), \
                patch.object(journal,"delivery_snapshot",return_value=snapshot), \
                patch.object(journal,"verify_distribution",return_value={"release":43,"cdn":38}):
            done=journal.complete_active(tx,self.bundle)
            # Simulate a new recovery dispatch after the previous response was lost.
            os.environ["GITHUB_RUN_ID"]="789"
            self.assertEqual(journal.completed_record(tx)[0],done)
            self.assertEqual(journal.recover_active(tx),done)
            with patch.object(journal,"verify_distribution",return_value={"release":43,"cdn":37}):
                with self.assertRaisesRegex(ValueError,"incomplete delivery"):
                    journal.recover_active(tx)
            with patch.object(journal,"delivery_snapshot",return_value=dict(snapshot,release_id=999)):
                with self.assertRaisesRegex(ValueError,"snapshot changed"):
                    journal.recover_active(tx)
        self.assertEqual(journal.remote_sha(journal.COMPLETED+tx),done)
        self.assertIsNone(journal.remote_sha(journal.ACTIVE))

    def test_unknown_completion_and_corrupt_completion_fail_closed(self):
        _, metadata, _, raw = self.recovery_fixture()
        tx, commit = self.activate_recovery_fixture(metadata)
        self.apply_active(tx)
        with self.assertRaisesRegex(ValueError,"active promotion"):
            journal.completed_record(tx)
        # A corrupt marker with an unrelated parent must not be accepted.
        self.git("push","origin",self.record["target_main"]+":"+journal.COMPLETED+tx)
        self.git("push","origin",":"+journal.ACTIVE)
        with self.assertRaisesRegex(ValueError,"does not descend directly"):
            journal.completed_record(tx)
        self.assertEqual(journal.remote_sha(journal.COMPLETED+tx),self.record["target_main"])

    def scheduled_env(self,sha):
        event=self.work.parent/"schedule-event.json"
        event.write_text(json.dumps({"schedule":"0 0 * * *"}))
        return dict(self.env,GITHUB_SHA=sha,GITHUB_EVENT_NAME="schedule",
                    GITHUB_RUN_ID="456",GITHUB_RUN_ATTEMPT="1",
                    GITHUB_EVENT_PATH=str(event),GITHUB_REPOSITORY="fixture/repo",
                    GITHUB_STEP_SUMMARY=str(self.work.parent/"summary"),
                    GEOSITE_RECOVERY_MODE="true",GEOSITE_SCHEDULE_RECOVERY="true",
                    RECOVERY_TRANSACTION_ID="")

    def test_scheduled_idle_requires_exact_current_main(self):
        base=self.record["base_main"]
        self.git("checkout","--detach",base)
        env=self.scheduled_env(base)
        with patch.dict(os.environ,env),patch.object(journal,"__file__",str(self.work/"tools"/"journal.py")), \
                patch.object(journal,"recover_active") as recover:
            self.assertEqual(journal.recover_scheduled(),"idle")
            recover.assert_not_called()
            for key,value in (("GITHUB_EVENT_NAME","pull_request"),
                              ("GEOSITE_SCHEDULE_RECOVERY","false"),
                              ("RECOVERY_TRANSACTION_ID","f"*64),
                              ("GITHUB_SHA","a"*40)):
                with self.subTest(key=key),patch.dict(os.environ,{key:value}),self.assertRaises(ValueError):
                    journal.recover_scheduled()
            recover.assert_not_called()
        self.refs_unchanged()

    def test_scheduled_prepared_then_next_run_completion(self):
        _,metadata,_,raw=self.recovery_fixture()
        tx,commit=self.activate_recovery_fixture(metadata)
        base=self.record["base_main"]
        target=self.record["target_main"]
        self.git("checkout","--detach",base)
        with patch.dict(os.environ,self.scheduled_env(base)), \
                patch.object(journal,"__file__",str(self.work/"tools"/"journal.py")), \
                patch.object(journal,"release_metadata",return_value=metadata):
            self.assertEqual(journal.recover_scheduled(),"refs_committed")
            self.assertEqual(journal.observe(self.record),"BOTH_COMMITTED_UNVERIFIED")
            self.assertEqual(journal.remote_sha(journal.ACTIVE),commit)
            self.assertIsNone(journal.remote_sha(journal.COMPLETED+tx))
            with self.assertRaisesRegex(ValueError,"exact current main"):
                journal.recover_scheduled()
        self.git("checkout","--detach",target)
        self.git("push","--force","origin",target+":"+journal.ROLLING_TAG)
        snapshot=dict(release_id=metadata["id"],release_commit=raw,tag_commit=target)
        # Simulate the publisher's already delivered bytes, exercising real
        # completion and atomic lock deletion against the local bare remote.
        def complete(transaction):
            self.assertEqual(transaction,tx)
            return journal.complete_active(transaction,self.bundle)
        with patch.dict(os.environ,self.scheduled_env(target)), \
                patch.object(journal,"__file__",str(self.work/"tools"/"journal.py")), \
                patch.object(journal,"recover_active",side_effect=complete), \
                patch.object(journal,"delivery_snapshot",return_value=snapshot):
            with patch.object(journal,"verify_distribution",return_value={"release":43,"cdn":37}):
                with self.assertRaisesRegex(ValueError,"incomplete delivery"):
                    journal.recover_scheduled()
            self.assertEqual(journal.remote_sha(journal.ACTIVE),commit)
            with patch.object(journal,"verify_distribution",return_value={"release":43,"cdn":38}):
                self.assertEqual(journal.recover_scheduled(),"delivery_verified")
            proof=journal.completed_record(tx)[2]
            self.assertEqual(proof["recovery_run_id"],"456")
            self.assertEqual(journal.recover_scheduled(),"idle")

    def test_scheduled_conflict_never_enters_recovery_writer(self):
        _,metadata,_,_=self.recovery_fixture()
        tx,commit=self.activate_recovery_fixture(metadata)
        self.git("checkout","--detach",self.record["base_main"])
        # Move only State, simulating a competing writer.
        self.git("push","origin",self.record["target_state"]+":"+journal.REF)
        with patch.dict(os.environ,self.scheduled_env(self.record["base_main"])), \
                patch.object(journal,"__file__",str(self.work/"tools"/"journal.py")), \
                patch.object(journal,"recover_active") as recover:
            with self.assertRaisesRegex(ValueError,"conflicting active transaction"):
                journal.recover_scheduled()
            recover.assert_not_called()
        self.assertEqual(journal.remote_sha(journal.ACTIVE),commit)
        self.assertIsNone(journal.remote_sha(journal.COMPLETED+tx))

    def test_scheduled_context_requires_transaction_and_actual_event(self):
        _,metadata,_,_=self.recovery_fixture()
        tx,commit=self.activate_recovery_fixture(metadata)
        env=self.scheduled_env(self.record["base_main"])
        env["RECOVERY_TRANSACTION_ID"]=tx
        self.assertTrue(journal.recovery_context(tx,self.record,env,prepared=True))
        for key,value in (("RECOVERY_TRANSACTION_ID","f"*64),("GEOSITE_SCHEDULE_RECOVERY","false"),
                          ("GITHUB_EVENT_NAME","push"),("GITHUB_SHA",self.record["target_main"])):
            with self.subTest(key=key),self.assertRaises(ValueError):
                journal.recovery_context(tx,self.record,dict(env,**{key:value}),prepared=True)
        Path(env["GITHUB_EVENT_PATH"]).write_text(json.dumps({"inputs":{"recovery_transaction":tx}}))
        with self.assertRaisesRegex(ValueError,"exclusive scheduled recovery"):
            journal.recovery_context(tx,self.record,env,prepared=True)

    def test_v2_target_state_unreceipted_mutation_rejected(self):
        _,metadata,_,_=self.recovery_fixture()
        target=json.loads(journal.blob(self.record["target_state"],journal.STATE))
        target["domains"]["fixture.example"]["last_asns"]=["12389","99999"]
        self.record["target_state"]=state_commit(self.record["base_state"],target)
        with self.assertRaisesRegex(ValueError,"unreceipted changes"):
            journal.validate_targets(self.record)
        self.refs_unchanged()

    def test_v2_target_main_extra_file_or_edit_rejected(self):
        self.recovery_fixture()
        original=self.record["target_main"]
        for name in ("seed",LOCAL):
            with self.subTest(path=name):
                self.git("reset","--hard",original)
                with Path(name).open("a") as out:
                    out.write("\nunauthorized.example\n")
                self.git("add",name)
                self.git("commit","--amend","--no-edit")
                main=self.git("rev-parse","HEAD")
                target=json.loads(journal.blob(self.record["target_state"],journal.STATE))
                target["domains"]["fixture.example"]["applied_commit"]=main
                self.record.update(target_main=main,
                    target_state=state_commit(self.record["base_state"],target))
                with self.assertRaisesRegex(ValueError,"target main"):
                    journal.validate_targets(self.record)
                self.refs_unchanged()

    def test_v2_receipt_wrong_source_row_digest_rejected(self):
        self.recovery_fixture()
        path=Path(journal.RECEIPT_DIR)/(self.record["base_state"]+".json")
        receipt=json.loads(path.read_text())
        receipt["promotions"][0]["state_row_sha256"]="f"*64
        path.write_bytes(journal.canonical(receipt))
        self.git("add",str(path))
        self.git("commit","--amend","--no-edit")
        main=self.git("rev-parse","HEAD")
        target=json.loads(journal.blob(self.record["target_state"],journal.STATE))
        target["domains"]["fixture.example"]["applied_commit"]=main
        self.record.update(target_main=main,
            target_state=state_commit(self.record["base_state"],target),
            receipt_sha256=journal.digest(path.read_bytes()))
        with self.assertRaisesRegex(ValueError,"source row digest"):
            journal.validate_targets(self.record)
        self.refs_unchanged()

    def test_atomic_capability_absent_never_falls_back_to_sequential(self):
        def atomic(enabled):
            self.git("--git-dir",str(self.remote),"config","receive.advertiseAtomic",
                     "true" if enabled else "false")
        atomic(False)
        with self.assertRaisesRegex(RuntimeError,"git push failed"):
            self.activate()
        self.refs_unchanged()
        journal.require_idle()
        self.assertIsNone(journal.remote_sha(journal.PREFIX+journal.identity(self.record)))
        atomic(True)
        tx,commit=self.activate()
        atomic(False)
        with self.assertRaisesRegex(RuntimeError,"git push failed"):
            self.apply_active(tx)
        self.refs_unchanged()
        self.assertEqual(journal.remote_sha(journal.ACTIVE),commit)
        atomic(True)
        self.assertEqual(self.apply_active(tx),
                         (self.record["target_main"],self.record["target_state"]))

    def test_atomic_capability_absent_at_completion_retains_active(self):
        tx,commit,raw,metadata=self.prepare_delivery()
        self.git("--git-dir",str(self.remote),"config","receive.advertiseAtomic","false")
        with self.assertRaisesRegex(RuntimeError,"git push failed"):
            self.complete_fixture(tx,metadata,{"release":43,"cdn":38})
        self.assertEqual(journal.remote_sha(journal.ACTIVE),commit)
        self.assertIsNone(journal.remote_sha(journal.COMPLETED+tx))
        self.git("--git-dir",str(self.remote),"config","receive.advertiseAtomic","true")
        done=self.complete_fixture(tx,metadata,{"release":43,"cdn":38})
        self.assertEqual(journal.remote_sha(journal.COMPLETED+tx),done)
        journal.require_idle()


if __name__ == "__main__":
    unittest.main()
