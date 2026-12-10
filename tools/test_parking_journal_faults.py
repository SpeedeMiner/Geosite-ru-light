"""Fault tests for typed parking transactions against a local bare Git remote.

Real Git CAS, journal and bundle replay; only external release metadata/CDN
verification are mocked. No network or production writes.
"""
import copy
import json
import os
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
import promotion_transaction_journal as journal
from test_promotion_transaction_journal import JournalTest as BaseFixture
from test_parking_retirement_plan import ParkingPlanTest as PlanFixture
from test_parking_recovery_transaction import RecoveryTransactionTest as RecoveryFixture
from parking_transaction import materialize
from apply_auto_promotion import apply_files,mark_applied,state_commit,mutation_paths,digest,reconcile_receipts
from retired_domains import PATH,read

class ParkingJournalFaultTest(TestCase):
    # Borrow helpers, not the base fixture's tests.
    git=BaseFixture.git
    setUp=BaseFixture.setUp
    recovery_fixture=BaseFixture.recovery_fixture
    refs_unchanged=BaseFixture.refs_unchanged
    apply_active=BaseFixture.apply_active
    scheduled_env=BaseFixture.scheduled_env
    publication_env=BaseFixture.publication_env

    def build_target(self,source,tip,base,cycle,adds,removes,metadata):
        receipt=dict(schema_version=1,base_main=base,state_tip=tip,dry_run=False,
            validation="full_build_and_semantic_gate_passed",
            validated_dat_sha256=self.record["dat_sha256"],
            validated_bundle_sha256=self.record["bundle_sha256"],
            rolling_sha256=self.record["rolling_sha256"],cycle_key=cycle,
            state_sha256=digest(source),blocked_by_cap=False,
            previous_cycle_usage={"promotions":0,"exclusions":0},promotions=adds,exclusions=removes)
        apply_files(Path.cwd(),receipt)
        path=Path(journal.RECEIPT_DIR)/(tip+".json")
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(journal.canonical(receipt))
        self.git("add",str(path),*sorted(mutation_paths(receipt)))
        self.git("commit","-m","typed parking operation")
        main=self.git("rev-parse","HEAD")
        target=mark_applied(source,receipt,main)
        target_tip=state_commit(tip,target)
        with patch.object(journal,"release_metadata",return_value=metadata):
            baseline=journal.capture_baseline(receipt["rolling_sha256"],repo="fixture/repo")
        self.record.update(schema_version=2,base_main=base,base_state=tip,
             target_main=main,target_state=target_tip,cycle=cycle,release_baseline=baseline,
             receipt_sha256=journal.digest(path.read_bytes()))
        self.env.update(GITHUB_SHA=base,GITHUB_REPOSITORY="fixture/repo")
        return target

    def activate(self,metadata):
        with patch.dict(os.environ,self.env),patch.object(journal,"release_metadata",return_value=metadata):
            return journal.persist_prepared(self.record,self.bundle,activate=True)

    def test_retire_and_restore_with_atomic_failure_and_delivery_retry(self):
        _,metadata,_,_=self.recovery_fixture()
        self.git("reset","--hard",self.record["base_main"])
        source,cats,h=PlanFixture().fixture()
        for p in ("local/ru.txt","data/v11-approved-effective-ru.txt"):
            Path(p).write_text("full:"+h+"\nfull:api."+h+"\n")
        PATH.write_text('{"schema_version":1,"domains":{}}\n')
        Path("data/auto-direct-traffic-candidates.tsv").write_text(h+"\tdocumented current DIRECT traffic policy\n")
        self.git("add",".");self.git("commit","-m","parking source")
        base=self.git("rev-parse","HEAD")
        self.git("push","origin",base+":"+journal.MAIN)
        source["domains"][h]["parking_receipts"][-1]["source_sha"]=base
        tip=state_commit(self.record["base_state"],source)
        self.git("push","origin",tip+":"+journal.REF)
        candidate=PlanFixture().plan(source,cats,sources=lambda _:["data/v11-approved-effective-ru.txt","local/ru.txt"])["proposals"][0]
        target=self.build_target(source,tip,base,"2026-12-19",[],[materialize(candidate)],metadata)
        tx,commit=self.activate(metadata)
        with self.assertRaisesRegex(ValueError,"both exact target refs"):
            journal.authorize_publication(self.bundle,self.publication_env(tx))
        hook=self.remote/"hooks/update"
        hook.write_text("#!/bin/sh\n[ \"$1\" != '"+journal.REF+"' ]\n");hook.chmod(0o700)
        with self.assertRaisesRegex(RuntimeError,"git push failed"):
            self.apply_active(tx)
        self.refs_unchanged()
        self.assertEqual(journal.remote_sha(journal.ACTIVE),commit)
        hook.unlink()
        # Resume the prepared transaction in a different trusted schedule run.
        self.git("checkout","--detach",base)
        with patch.dict(os.environ,self.scheduled_env(base)),patch.object(journal,"__file__",str(self.work/"tools/journal.py")),patch.object(journal,"release_metadata",return_value=metadata):
            self.assertEqual(journal.recover_scheduled(),"refs_committed")
        self.assertEqual(journal.observe(self.record),"BOTH_COMMITTED_UNVERIFIED")
        self.assertEqual(reconcile_receipts(self.record["target_main"],target)["2026-12-19"]["exclusions"],1)
        self.finish_delivery(tx,commit,metadata)
        # Start a second, independent typed transaction from the committed
        # retirement, with fresh recovery observations and current policy.
        retired_main=self.record["target_main"]
        retired_tip=self.record["target_state"]
        self.git("checkout","--detach",retired_main)
        recovery_source=copy.deepcopy(target)
        op=RecoveryFixture().ready(recovery_source,read(PATH),h,retired_main)
        recovery_tip=state_commit(retired_tip,recovery_source)
        self.git("push","origin",recovery_tip+":"+journal.REF)
        delivered=copy.deepcopy(self.delivered_metadata)
        self.record["rolling_sha256"]=self.record["dat_sha256"]
        self.record["run_id"]="789";self.env["GITHUB_RUN_ID"]="789"
        restored=self.build_target(recovery_source,recovery_tip,retired_main,"2027-01-03",[op],[],delivered)
        tx2,commit2=self.activate(delivered)
        self.apply_active(tx2)
        self.assertNotEqual(tx,tx2)
        self.finish_delivery(tx2,commit2,delivered)
        usage=reconcile_receipts(self.record["target_main"],restored)
        self.assertEqual(usage["2026-12-19"]["exclusions"],1)
        self.assertEqual(usage["2027-01-03"]["promotions"],1)
        self.assertEqual(json.loads(journal.blob(self.record["target_main"],str(PATH)))["domains"][h]["status"],"restored")
        self.assertEqual(journal.completed_record(tx)[2]["downloads"],{"release":43,"cdn":38})
        self.assertEqual(journal.completed_record(tx2)[2]["downloads"],{"release":43,"cdn":38})

    def finish_delivery(self,tx,commit,old_metadata):
        from verify_geosite_distribution import CDN
        main=self.record["target_main"]
        self.git("checkout","--detach",main)
        self.git("switch","--orphan","delivery-"+tx[:12])
        for path in self.bundle.iterdir():
            if CDN.fullmatch(path.name):
                Path(path.name).write_bytes(path.read_bytes())
        self.git("add",".");self.git("commit","-m","fixture delivery")
        raw=self.git("rev-parse","HEAD")
        self.git("push","--force","origin",raw+":"+journal.RELEASE)
        self.git("push","--force","origin",main+":"+journal.ROLLING_TAG)
        self.git("checkout","--detach",main)
        metadata=dict(id=old_metadata["id"],tag_name="latest-optimized",draft=False,prerelease=False,
            body="- Source commit: ["+chr(96)+main+chr(96)+"]\n- DAT SHA-256: "+chr(96)+self.record["dat_sha256"]+chr(96),
            assets=[dict(name=p.name,digest="sha256:"+journal.digest(p.read_bytes())) for p in self.bundle.iterdir() if p.name!=journal.SEAL])
        self.delivered_metadata=metadata
        snapshot=dict(release_id=metadata["id"],release_commit=raw,tag_commit=main)
        env=self.scheduled_env(main)
        env["RECOVERY_TRANSACTION_ID"]=tx
        # Keep the active pointer after 80/81 downloads. Then complete the
        # same durable journal when all channels are verified.
        with patch.dict(os.environ,env),patch.object(journal,"delivery_snapshot",return_value=snapshot):
            with patch.object(journal,"verify_distribution",return_value={"release":43,"cdn":37}):
                with self.assertRaisesRegex(ValueError,"incomplete delivery"):
                    journal.complete_active(tx,self.bundle)
            self.assertEqual(journal.remote_sha(journal.ACTIVE),commit)
            self.assertIsNone(journal.remote_sha(journal.COMPLETED+tx))
            with patch.object(journal,"verify_distribution",return_value={"release":43,"cdn":38}):
                journal.complete_active(tx,self.bundle)
        journal.require_idle()
