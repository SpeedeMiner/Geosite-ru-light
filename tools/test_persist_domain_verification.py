import json
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from persist_domain_verification import prepare,push,REF,STATE
from test_domain_verification_state import report
from datetime import date
from test_daily_cycle import daily
from weekly_vpn_evidence_contract import VERSION

class PersistenceTest(unittest.TestCase):
    def test_real_git_branch_write_idempotence_and_scope(self):
        self.exercise_bootstrap(True)

    def test_bootstrap_without_seed_file_or_remote_branch(self):
        self.exercise_bootstrap(False)

    def test_current_report_and_receipt_binding_real_git(self):
        self.exercise_bootstrap(False, current=True)

    def test_research_only_real_git_no_evidence_and_next_day(self):
        self.exercise_bootstrap(False, research_only=True)

    def exercise_bootstrap(self, seeded, current=False, research_only=False):
        old=os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            top=Path(tmp)
            remote=top/"remote.git"
            def run(*a):
                return subprocess.check_output(["git",*a],text=True,stderr=subprocess.STDOUT).strip()
            run("init","--bare",str(remote))
            work=top/"work";work.mkdir()
            try:
                os.chdir(work)
                run("init","-b","main")
                run("config","user.email","fixture@example.com")
                run("config","user.name","fixture")
                path=Path(STATE);path.parent.mkdir()
                if seeded:
                    path.write_text('{"schema_version":1,"domains":{}}\n')
                Path("protected.txt").write_text("unchanged\n")
                run("add",".");run("commit","-m","base")
                base=run("rev-parse","HEAD")
                run("remote","add","origin",str(remote));run("push","origin","main")
                self.assertEqual(run("ls-remote","origin",REF),"")
                raw=report(date(2026,12,7),1,{"1":"ALIVE_RU","2":"ALIVE_RU"},"weekly_delta")
                if current:
                    raw=daily(date(2026,12,7),1)
                    raw.update(evidence_contract=VERSION,plan_sha256="a"*64,
                               complete=1,state_tip=None,full_weekly_run=False)
                if research_only:
                    raw=dict(evidence_contract=VERSION,event="schedule",source_run="1",
                             cycle_key="2026-12-07",full_weekly_run=False,
                             canary_required=True,tls_trust_store_required=True,
                             targets=[],batch_count=0,state_tip=None,
                             research_queue={"example.com":{"reasons":["direct_traffic_candidate"],
                                 "first_seen_at":"2026-12-07T00:00:00Z",
                                 "first_source":"direct_traffic_candidate",
                                 "first_seen_quality":"observed",
                                 "signals":["DOCUMENTED_DIRECT"],"seeds":[],
                                 "evidence":"fixture provenance"}},
                             scheduler_seen={"example.com":"2026-12-07"},
                             scheduler_first_observation={})
                raw.update(source_sha=base,source_attempt="1")
                rp=top/"report.json";rp.write_text(json.dumps(raw))
                out=top/"state.json";receipt=top/"receipt.json";summary=top/"report.md"
                env=dict(GITHUB_EVENT_NAME="schedule",GITHUB_REF="refs/heads/main",GITHUB_SHA=base,
                         GITHUB_RUN_ID="1",GITHUB_RUN_ATTEMPT="1")
                def hash_file(path):
                    return hashlib.sha256(path.read_bytes()).hexdigest()

                def prepare_state():
                    if current:
                        os.environ["VPN_REPORT_SHA256"]=hash_file(rp)
                        os.environ["VPN_CYCLE_KEY"]="2026-12-07"
                    if research_only:
                        os.environ["VPN_PLAN_SHA256"]=hash_file(rp)
                        os.environ["VPN_CYCLE_KEY"]=raw["cycle_key"]
                    prepare(rp,out,summary,receipt,require_current=current or research_only,
                            research_only=research_only)
                    if current or research_only:
                        os.environ["STATE_RECEIPT_SHA256"]=hash_file(receipt)

                def push_state():
                    push(rp,out,receipt,require_current=current or research_only,
                         research_only=research_only)

                with patch.dict(os.environ,env):
                    prepare_state()
                    if research_only:
                        original=rp.read_bytes()
                        rp.write_bytes(original+b" ")
                        with self.assertRaisesRegex(ValueError,"plan digest"):
                            push_state()
                        rp.write_bytes(original)
                        push_state()
                        tip=run("ls-remote","origin",REF).split()[0]
                        self.assertEqual(run("diff","--name-only",base,tip),STATE)
                        self.assertEqual(run("ls-remote","origin","refs/heads/main").split()[0],base)
                        saved=json.loads(run("show",tip+":"+STATE))
                        self.assertEqual(saved["domains"],{})
                        self.assertNotIn("daily_plan",saved)
                        self.assertEqual(saved["research_queue"],raw["research_queue"])
                        self.assertEqual(saved["scheduler_seen"],raw["scheduler_seen"])
                        # Restore the real persisted State through the next
                        # day's scheduler without rediscovering this host.
                        from augment_weekly_vpn_plan import augment
                        from persist_domain_verification import load_state
                        restored=load_state(tip,existing_branch=True)
                        next_plan=augment(dict(cycle_key="2026-12-08",event="schedule",
                                               planned_at="2026-12-08T01:00:00Z",targets=[]),
                                          {"RU":{"domain_suffix":["ru"]}},
                                          {},set(),restored,{})
                        self.assertEqual([r["host"] for r in next_plan["targets"]],["example.com"])
                        self.assertEqual(next_plan["batch_count"],1)
                        self.assertEqual(next_plan["targets"][0]["research"],raw["research_queue"]["example.com"])
                        self.assertEqual(next_plan["scheduler_seen"],raw["scheduler_seen"])
                        self.assertEqual(next_plan["discovery_cohort"],[])
                        self.assertEqual(restored["domains"],{})
                        raw.update(state_tip=tip,cycle_key="2026-12-08")
                        rp.write_text(json.dumps(raw))
                        prepare_state();push_state()
                        self.assertEqual(run("ls-remote","origin",REF).split()[0],tip)
                        self.assertEqual(json.loads(receipt.read_text())["changed"],0)
                        raw.update(targets=[{"host":"example.com"}],batch_count=1)
                        rp.write_text(json.dumps(raw))
                        with self.assertRaisesRegex(ValueError,"empty daily effective plan"):
                            prepare_state()

                        # Bind an empty plan, then a next-day nonempty plan.
                        # Neither historical spend nor the empty plan blocks it.
                        from weekly_vpn_daily_budget import KEY
                        def reserve_plan():
                            rp.write_text(json.dumps(raw))
                            os.environ["VPN_PLAN_SHA256"]=hash_file(rp)
                            os.environ["VPN_CYCLE_KEY"]=raw["cycle_key"]
                            with patch("persist_domain_verification.utc_day",return_value=raw["cycle_key"]):
                                prepare(rp,out,summary,receipt,require_current=True,reservation=True)
                                os.environ["STATE_RECEIPT_SHA256"]=hash_file(receipt)
                                return push(rp,out,receipt,require_current=True,reservation=True)
                        raw.update(targets=[],batch_count=0)
                        initialized=reserve_plan()
                        self.assertNotIn(KEY,load_state(initialized,existing_branch=True))
                        raw.update(state_tip=initialized,cycle_key="2026-12-09",
                                   source_run="2",targets=[{"host":"example.com","cohort":"weekly_delta","type":"full"}],batch_count=1)
                        os.environ["GITHUB_RUN_ID"]="2"
                        reserved=reserve_plan()
                        plan_hash=hash_file(rp)
                        prior=load_state(reserved,existing_branch=True)
                        self.assertEqual(prior[KEY]["hosts"],1)
                        self.assertEqual(prior["vpn_pending"]["example.com"]["since"],"2026-12-09")
                        self.assertEqual(prior["domains"],{})
                        self.assertNotIn("daily_plan",prior)
                        self.assertEqual(prior["research_queue"],raw["research_queue"])
                        self.assertEqual(run("rev-parse",reserved+"^"),initialized)

                        # The receipt cannot be used against an unrelated tip
                        # or a different effective plan. Only verified evidence
                        # advances the original daily lock and streak.
                        evidence=daily(date(2026,12,9),2)
                        evidence.update(evidence_contract=VERSION,plan_sha256=plan_hash,
                                        complete=1,state_tip=initialized,full_weekly_run=False,
                                        source_sha=base,source_attempt="1",batch_count=1)
                        rp.write_text(json.dumps(evidence))
                        os.environ["VPN_REPORT_SHA256"]=hash_file(rp)
                        os.environ["VPN_RESERVED_STATE_TIP"]=initialized
                        with self.assertRaisesRegex(ValueError,"state changed"):
                            prepare(rp,out,summary,receipt,require_current=True,reserved_evidence=True)
                        os.environ["VPN_RESERVED_STATE_TIP"]=reserved
                        evidence["plan_sha256"]="f"*64
                        rp.write_text(json.dumps(evidence))
                        os.environ["VPN_REPORT_SHA256"]=hash_file(rp)
                        with self.assertRaisesRegex(ValueError,"does not match"):
                            prepare(rp,out,summary,receipt,require_current=True,reserved_evidence=True)
                        evidence["plan_sha256"]=plan_hash
                        rp.write_text(json.dumps(evidence))
                        os.environ["VPN_REPORT_SHA256"]=hash_file(rp)
                        prepare(rp,out,summary,receipt,require_current=True,reserved_evidence=True)
                        os.environ["STATE_RECEIPT_SHA256"]=hash_file(receipt)
                        tip2=push(rp,out,receipt,require_current=True,reserved_evidence=True)
                        final=load_state(tip2,existing_branch=True)
                        self.assertEqual(final[KEY],prior[KEY])
                        self.assertNotIn("example.com",final["vpn_pending"])
                        self.assertEqual(final["domains"]["example.com"]["consecutive_success_cycles"],1)
                        self.assertEqual(final["daily_plan"]["candidates"],["example.com"])
                        self.assertEqual(run("ls-remote","origin","refs/heads/main").split()[0],base)
                        with self.assertRaisesRegex(ValueError,"state changed"):
                            prepare(rp,out,summary,receipt,require_current=True,reserved_evidence=True)
                        return
                    if current:
                        original_report=rp.read_bytes()
                        original_receipt=receipt.read_bytes()
                        original_state=out.read_bytes()
                        # The original digest from collector is not recomputed
                        # by the write job after an artifact substitution.
                        rp.write_bytes(original_report+b" ")
                        with self.assertRaisesRegex(ValueError,"collector report digest"):
                            push_state()
                        # Even with a new collector digest, the old prepare
                        # receipt must not authorize another report.
                        os.environ["VPN_REPORT_SHA256"]=hash_file(rp)
                        with self.assertRaisesRegex(ValueError,"receipt identity"):
                            push_state()
                        rp.write_bytes(original_report)
                        os.environ["VPN_REPORT_SHA256"]=hash_file(rp)
                        receipt.write_bytes(original_receipt+b" ")
                        with self.assertRaisesRegex(ValueError,"prepared state receipt digest"):
                            push_state()
                        receipt.write_bytes(original_receipt)
                        out.write_bytes(original_state+b" ")
                        with self.assertRaisesRegex(ValueError,"receipt identity"):
                            push_state()
                        out.write_bytes(original_state)
                        for key,value in (("attempt","2"),("cycle","2026-12-08"),
                                          ("plan_sha256","b"*64),("changed",False)):
                            bad=json.loads(original_receipt)
                            bad[key]=value
                            receipt.write_text(json.dumps(bad))
                            os.environ["STATE_RECEIPT_SHA256"]=hash_file(receipt)
                            with self.assertRaisesRegex(ValueError,"receipt identity"):
                                push_state()
                        bad=json.loads(original_receipt)
                        bad["changed"]=0
                        receipt.write_text(json.dumps(bad))
                        os.environ["STATE_RECEIPT_SHA256"]=hash_file(receipt)
                        with self.assertRaisesRegex(ValueError,"change flag"):
                            push_state()
                        receipt.write_bytes(original_receipt)
                        os.environ["STATE_RECEIPT_SHA256"]=hash_file(receipt)
                        self.assertEqual(run("ls-remote","origin",REF),"")
                    push_state()
                    tip=run("ls-remote","origin",REF).split()[0]
                    self.assertEqual(run("diff","--name-only",base,tip),STATE)
                    self.assertEqual(run("ls-remote","origin","refs/heads/main").split()[0],base)
                    self.assertEqual(json.loads(run("show",tip+":"+STATE))["domains"]["example.com"]["consecutive_success_cycles"],1)
                    if current:
                        # A later plan must explicitly bind the observed tip.
                        raw["state_tip"]=tip
                        rp.write_text(json.dumps(raw))
                    prepare_state();push_state()
                    self.assertEqual(run("ls-remote","origin",REF).split()[0],tip)
                    self.assertEqual(json.loads(receipt.read_text())["changed"],0)
                    self.assertEqual(json.loads(run("show",tip+":"+STATE))["domains"]["example.com"]["consecutive_success_cycles"],1)
                with patch.dict(os.environ,dict(env,GITHUB_EVENT_NAME="pull_request")):
                    with self.assertRaises(ValueError):prepare(rp,out,summary,receipt)
            finally:
                os.chdir(old)

class RegistrationBatchPersistenceTest(unittest.TestCase):
    def test_one_subprocess_and_no_credentials(self):
        from persist_domain_verification import bounded_batch
        from types import SimpleNamespace
        hosts=["a.example.com","b.example.com"]
        output={h:{"status":"unregistered","registrable_domain":"example.com"} for h in hosts}
        with patch.dict(os.environ,{"GH_TOKEN":"fixture-secret","GITHUB_TOKEN":"fixture-secret"}), \
             patch("persist_domain_verification.subprocess.run",return_value=SimpleNamespace(stdout=json.dumps(output))) as run:
            self.assertEqual(bounded_batch(hosts,budget=60),output)
        self.assertEqual(run.call_count,1)
        args,kwargs=run.call_args
        self.assertIn("--batch",args[0])
        self.assertEqual(kwargs["input"],"a.example.com\nb.example.com\n")
        self.assertEqual(kwargs["timeout"],60)
        self.assertNotIn("GH_TOKEN",kwargs["env"])
        self.assertNotIn("GITHUB_TOKEN",kwargs["env"])

    def test_batch_budget_tail_remains_pending(self):
        from datetime import timedelta
        from domain_verification_state import empty,update
        s=empty()
        day=date(2026,12,7)
        for i in range(3):
            r=daily(day+timedelta(days=i),i+1,"UNKNOWN")
            r["rows"].append(dict(r["rows"][0],host="other.example.net"))
            r["targets"]=r["utls_complete"]=2
            def batch(hosts, *, budget):
                self.assertEqual(hosts,["example.com","other.example.net"])
                return {"example.com":{"status":"unregistered"},
                        "other.example.net":{"status":"inconclusive","reason":"batch_budget_exhausted"}}
            s,_=update(s,r,lambda h:self.fail("individual callback"),registration_batch=batch)
        self.assertEqual(s["domains"]["example.com"]["quarantine_status"],"evicted")
        self.assertTrue(s["domains"]["other.example.net"]["candidate_registration_pending"])
        self.assertNotIn("registration",s["domains"]["other.example.net"])
