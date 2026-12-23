import json
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from persist_domain_verification import prepare,push,report_identity,REF,STATE
from test_domain_verification_state import report
from datetime import date
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('weekly_vpn_evidence_contract'); VERSION = _w4_m.VERSION


def daily(day, run, verdict="ALIVE_RU", cohort="weekly_delta", hour="01:00:00"):
    r = report(day, run, {"1": verdict, "2": verdict}, cohort)
    r["cycle_key"] = r.pop("week_key")
    r["rows"][0]["last_checked_at"] = day.isoformat() + "T" + hour + "Z"
    return r

class PersistenceTest(unittest.TestCase):
    def test_partial_report_identity_preserves_status_for_native_validation(self):
        report_data = {"status": "warning", "incomplete_shards": [{"batch_index": 1}],
                       "rows": [{"host": "example.com", "unneeded": "detail"}]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            path.write_text(json.dumps(report_data))
            with patch("locked_geosite_inputs.native", return_value=b'{}') as native:
                report_identity(path)
            projected = json.loads(native.call_args.kwargs["raw"])["report"]
            self.assertEqual(projected["status"], "warning")
            self.assertEqual(projected["rows"], [{"host": "example.com"}])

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
                        from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('augment_weekly_vpn_plan'); augment = _w4_m.augment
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
                        from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('weekly_vpn_daily_budget'); KEY = _w4_m.KEY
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


class StateGitBoundaryTest(unittest.TestCase):
    def test_lightweight_guard_missing_is_not_malformed_success(self):
        from persist_domain_verification import remote_sha
        for value in (None,'a'*40):
            with patch('locked_geosite_inputs.native',return_value=json.dumps(value).encode()) as native:
                self.assertEqual(remote_sha(REF),value)
                native.assert_called_once_with('journal-release','remote-ref',raw=json.dumps(
                    dict(ref=REF),sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")+b"\n")
        with patch('locked_geosite_inputs.native',side_effect=ValueError('ERROR: git ls-remote failed (128)')):
            with self.assertRaises(RuntimeError):remote_sha(REF)

    def test_state_read_preserves_independent_logical_validation_and_schema_policy(self):
        from persist_domain_verification import load_state
        from domain_verification_codec import serialize
        from test_domain_verification_codec import fixture
        from domain_verification_state import empty
        state=fixture();tip='a'*40
        for version in (2,3):
            raw=serialize(state,version=version)
            with patch('persist_domain_verification.state_git',return_value=raw) as native:
                self.assertEqual(load_state(tip,existing_branch=True),state)
                native.assert_called_once_with('state-read',tip,'existing')
                if version==3:
                    with self.assertRaisesRegex(ValueError,'compact State writes disabled'):
                        load_state(tip,allow_compact=False)
        with patch('persist_domain_verification.state_git',return_value=b'') as native:
            self.assertEqual(load_state(tip),empty())
            native.assert_called_once_with('state-read',tip,'new')
        with patch('persist_domain_verification.state_git',return_value=b'{"schema_version":1,"domains":[],"extra":1}'):
            with self.assertRaises(ValueError):load_state(tip)

    def test_state_snapshot_fetch_authority_precedes_reader(self):
        from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('augment_weekly_vpn_plan'); snapshot = _w4_m.snapshot
        import base64
        tip='a'*40;state={'schema_version':1,'domains':{}}
        raw=json.dumps(state).encode()
        for value,expected in ((dict(tip=None,data=None),(state,None)),
                               (dict(tip=tip,data=base64.b64encode(raw).decode()),(state,tip))):
            with patch('persist_domain_verification.state_transaction',return_value=value) as native:
                self.assertEqual(snapshot(),expected)
                native.assert_called_once_with('current')
        with patch('persist_domain_verification.state_transaction',side_effect=ValueError('state ref changed')):
            with self.assertRaisesRegex(ValueError,'state ref changed'):snapshot()

    def test_exact_writer_bytes_and_logical_authority_of_promotion(self):
        from persist_domain_verification import write_state_commit
        from apply_auto_promotion import state_commit
        from domain_verification_codec import serialize_configured
        tip,commit='a'*40,'b'*40;state={'schema_version':1,'domains':{}}
        raw=serialize_configured(state)
        with patch('persist_domain_verification.state_git',return_value=(commit+'\n').encode()) as native:
            self.assertEqual(write_state_commit(tip,raw),commit)
            native.assert_called_once_with('state-write',tip,hashlib.sha256(raw).hexdigest(),raw=raw)
        with patch('apply_auto_promotion.load_state',return_value=state) as load, \
             patch('apply_auto_promotion.write_state_commit',return_value=commit) as native:
            self.assertEqual(state_commit(tip,state),commit)
            load.assert_called_once_with(tip,existing_branch=True)
            native.assert_called_once_with(tip,raw)
        with patch('apply_auto_promotion.load_state',return_value=state), \
             patch('apply_auto_promotion.write_state_commit') as native:
            with self.assertRaises(ValueError):state_commit(tip,{'schema_version':1,'domains':[]})
            native.assert_not_called()

    def test_state_push_retains_pre_post_ref_checks_and_noop(self):
        from persist_domain_verification import digest
        from domain_verification_codec import serialize_configured
        from test_domain_verification_codec import fixture
        previous={'schema_version':1,'domains':{}};state=fixture()
        base,tip,commit='a'*40,'b'*40,'c'*40;identity={'base':base};report={}
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);out=root/'state.json';receipt=root/'receipt.json'
            for candidate,changed,snapshot_tip,error in (
                    (previous,0,tip,None),
                    (state,1,'d'*40,'state changed before push'),
                    (state,1,tip,None)):
                raw=serialize_configured(candidate);out.write_bytes(raw)
                receipt.write_text(json.dumps(dict(identity,tip=tip,sha256=digest(raw),changed=changed)))
                with self.subTest(changed=changed,snapshot_tip=snapshot_tip), \
                     patch('persist_domain_verification.report_identity',return_value=(report,identity)), \
                     patch('persist_domain_verification.state_snapshot',return_value=(previous,snapshot_tip)), \
                     patch('persist_domain_verification.state_transaction',return_value=commit if changed else tip) as native:
                    if error:
                        with self.assertRaisesRegex(ValueError,error):push(root/'report',out,receipt)
                    else:self.assertEqual(push(root/'report',out,receipt),commit if changed else tip)
                    if error:native.assert_not_called()
                    else:
                        native.assert_called_once()
                        self.assertEqual(native.call_args.args,('push',))
                        self.assertEqual(native.call_args.kwargs['sha'],digest(raw))
