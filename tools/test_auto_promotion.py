import os
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest
from datetime import date,timedelta
from apply_auto_promotion import plan,push_transaction,digest,MAIN,REF,mark_applied,apply_files
from routing_assertions import CATEGORIES

WEEK=date(2026,12,14)
BASE="a"*40
TIP="b"*40
NEW="c"*40

def categories():
    result={c:{"domain":[],"domain_suffix":[]} for c in CATEGORIES}
    result["RU"]["domain_suffix"]=["ru"]
    return result

def cycle(i,positive=True,interval=7):
    verdict="ALIVE_RU" if positive else "UNKNOWN"
    return dict(run_id=str(i+1),source_sha=BASE,week_key=(WEEK-timedelta(days=interval*(1-i))).isoformat(),
                verdict=verdict,reasons=["trusted_external_ru_feed"] if positive else [],
                asns={str(a):dict(verdict=verdict,dns=positive,tls=positive,ip="8.8.8.8" if positive else None,
                    exit_ip=ip,sha256="d"*64) for a,ip in [(1,"1.1.1.1"),(2,"8.8.4.4")]})

def row(host,count=2):
    return dict(domain=host,rule_type="domain:",source="external_candidate",
                consecutive_success_cycles=count,consecutive_failure_cycles=0,
                last_run_id="2",last_week_key=WEEK.isoformat(),last_status="ALIVE_RU",
                last_asns=["1","2"],last_checked_at=WEEK.isoformat()+"T01:00:00+00:00",
                quarantine_status="ready_for_promotion",success_receipts=[cycle(0),cycle(1)])

def state(*hosts):
    return {"schema_version":1,"domains":{h:row(h) for h in hosts}}

def proposal(s,c=None):
    return plan(s,c or categories(),{},{"habr.com","4pda.to"},set(),{},WEEK.isoformat(),
                root_for=lambda h:"example.net" if h.endswith(".example.net") else h)

class PromotionTest(unittest.TestCase):
    def test_threshold_conflicts_and_caps(self):
        h="api.example.net";s=state(h)
        self.assertEqual(proposal(s)["promotions"][0]["rule"],"full:"+h)
        s["domains"][h]["consecutive_success_cycles"]=1
        self.assertFalse(proposal(s)["promotions"])
        s=state(h);s["domains"][h]["success_receipts"][1]["asns"]["2"]["verdict"]="GEO_OR_WAF_BLOCKED"
        self.assertFalse(proposal(s)["promotions"])
        for cat in ("BLOCK","GITHUB"):
            c=categories();c[cat]["domain_suffix"]=["example.net"]
            self.assertFalse(proposal(state(h),c)["promotions"])
        s=state(*(f"host{i}.example.net" for i in range(51)))
        self.assertTrue(proposal(s)["blocked_by_cap"])
        self.assertEqual(proposal(s)["suffix_proposals"][0]["rule"],"domain:example.net")
    def test_registry_exclusion_needs_all_proof(self):
        h="expired-example.net";s=state(h);r=s["domains"][h];c=categories();c["RU"]["domain"]=[h]
        cycles=[cycle(i,False,63) for i in range(3)]
        for i,x in enumerate(cycles):x["week_key"]=(WEEK-timedelta(days=63*(2-i))).isoformat()
        r.update(source="unknown_rotation",rule_type="full:",last_run_id="3",last_status="UNREGISTERED",
                 consecutive_success_cycles=0,consecutive_failure_cycles=3,quarantine_status="ready_for_unregistered_exclusion",
                 failure_receipts=cycles,registration_checked_week=WEEK.isoformat(),
                 registration={"status":"unregistered","registrable_domain":h,
                   "dns":{"status":"absent","answers":[{"ns":"a.net","ip":"1.1.1.1","aa":True,"parent_soa":True,"rcode":"NXDOMAIN"},
                   {"ns":"b.net","ip":"8.8.8.8","aa":True,"parent_soa":True,"rcode":"NXDOMAIN"}]},
                   "rdap":{"status":"absent","http":404,"url":"https://rdap.example.net/domain/"+h}})
        self.assertEqual(len(proposal(s,c)["exclusions"]),1)
        r["registration"]["dns"]["answers"][1]["aa"]=False
        self.assertFalse(proposal(s,c)["exclusions"])
    def test_main_failure_never_marks_state(self):
        s=state("api.example.net");receipt=proposal(s);calls=[]
        refs={MAIN:BASE,REF:TIP}
        def fail(*args,**kwargs):
            calls.append(args)
            raise RuntimeError("main push rejected")
        def no_state(*args):
            self.fail("state commit created before main")
        env={"GITHUB_REF":MAIN,"GITHUB_EVENT_NAME":"schedule"}
        with patch.dict(os.environ,env):
            with self.assertRaises(RuntimeError):push_transaction(BASE,TIP,NEW,s,receipt,get_ref=refs.get,push_git=fail,make_state=no_state)
        self.assertEqual(len(calls),1)
        self.assertEqual(s["domains"]["api.example.net"]["quarantine_status"],"ready_for_promotion")
    def test_success_order_and_pr_refusal(self):
        s=state("api.example.net");receipt=proposal(s);calls=[];refs={MAIN:BASE,REF:TIP}
        def push(*args,**kwargs):
            commit,ref=args[2].split(":",1);calls.append(ref);refs[ref]=commit
        def make(tip,updated):
            self.assertEqual(refs[MAIN],NEW)
            self.assertEqual(updated["domains"]["api.example.net"]["applied_commit"],NEW)
            return "e"*40
        with patch.dict(os.environ,{"GITHUB_REF":MAIN,"GITHUB_EVENT_NAME":"pull_request"}):
            with self.assertRaises(ValueError):push_transaction(BASE,TIP,NEW,s,receipt,get_ref=refs.get,push_git=push,make_state=make)
        self.assertEqual(calls,[])
        with patch.dict(os.environ,{"GITHUB_REF":MAIN,"GITHUB_EVENT_NAME":"schedule"}):
            self.assertEqual(push_transaction(BASE,TIP,NEW,s,receipt,get_ref=refs.get,push_git=push,make_state=make),"e"*40)
        self.assertEqual(calls,[MAIN,REF])

    def test_real_git_transaction_and_dry_run(self):
        import subprocess
        from unittest.mock import patch
        from apply_auto_promotion import execute, state_commit, git
        with TemporaryDirectory() as tmp:
            root=Path(tmp);remote=root/"remote.git";work=root/"work"
            def run(*args,cwd=None):
                return subprocess.check_output(["git",*args],cwd=cwd,text=True,stderr=subprocess.STDOUT).strip()
            run("init","--bare",str(remote));work.mkdir()
            run("init","-b","main",cwd=work)
            run("config","user.email","fixture@example.com",cwd=work)
            run("config","user.name","fixture",cwd=work)
            for name,content in {
                "local/ru.txt":"# seed\n",
                "data/v11-approved-effective-ru.txt":"# seed\n",
                "data/v11-external-domain-review.tsv":"# none\n",
                "data/corporate_discovery_seeds.tsv":"Example\tseed.example.net\n",
                "internal/ruunregistered/domains.go":"package ruunregistered\nvar domains = [...]string{\n}\nvar autoVerifiedFullLosses = [...]string{\n}\n",
                "tests/routing_assertions.yaml":"{}"
            }.items():
                path=work/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text(content)
            run("add",".",cwd=work);run("commit","-m","base",cwd=work)
            base=run("rev-parse","HEAD",cwd=work)
            run("remote","add","origin",str(remote),cwd=work);run("push","origin","main",cwd=work)
            s=state("api.example.net")
            old=os.getcwd()
            try:
                os.chdir(work)
                from apply_auto_promotion import remote_sha
                tip=state_commit(base,s)
                run("push","origin",tip+":"+REF,cwd=work)
                rolling=root/"rolling.dat";floor=root/"floor.dat"
                rolling.write_bytes(b"rolling");floor.write_bytes(b"floor")
                with patch.dict(os.environ,{"GITHUB_REF":MAIN,"GITHUB_EVENT_NAME":"schedule","GITHUB_SHA":base}), \
                     patch("apply_auto_promotion.snapshot",return_value=(s,tip)), \
                     patch("apply_auto_promotion.parse_dat",return_value=categories()), \
                     patch("apply_auto_promotion.load",return_value={"must_match_ru":[]}), \
                     patch("apply_auto_promotion.plan",return_value=proposal(s)), \
                     patch("apply_auto_promotion.validate_build",return_value="d"*64), \
                     patch("apply_auto_promotion.seal_bundle",return_value="f"*64), \
                     patch("apply_auto_promotion.publish_validated") as publish:
                    captured = StringIO()
                    with redirect_stdout(captured):
                        execute(rolling,floor,root/"dry",False)
                    self.assertEqual(remote_sha(MAIN),base)
                    self.assertEqual(remote_sha(REF),tip)
                    publish.assert_not_called()
                    with redirect_stdout(captured):
                        execute(rolling,floor,root/"apply",True)
                    self.assertIn("AUTO_PROMOTION applied and delivered", captured.getvalue())
                    self.assertIn("AUTO_PROMOTION dry-run validated", captured.getvalue())
                    publish.assert_called_once()
                    main=remote_sha(MAIN);state_tip=remote_sha(REF)
                    self.assertNotEqual(main,base);self.assertNotEqual(state_tip,tip)
                    import json
                    recorded=json.loads(git("show",state_tip+":data/domain-verification-state.json"))
                    self.assertEqual(recorded["domains"]["api.example.net"]["applied_commit"],main)
                    self.assertEqual(recorded["domains"]["api.example.net"]["quarantine_status"],"promoted")
                    self.assertIn("full:api.example.net",git("show",main+":local/ru.txt"))
                    self.assertEqual(git("diff","--name-only",tip,state_tip),"data/domain-verification-state.json")
                    from apply_auto_promotion import reconcile_receipts
                    reconcile_receipts(main,recorded)
                    with self.assertRaisesRegex(ValueError,"incomplete main -> state"):
                        reconcile_receipts(main,s)
                    with patch.dict(os.environ,{"GITHUB_SHA":main}), patch("apply_auto_promotion.snapshot",return_value=(s,state_tip)), \
                         patch("apply_auto_promotion.plan",side_effect=AssertionError("must detect partial before planning")):
                        with self.assertRaisesRegex(ValueError,"incomplete main -> state"):
                            execute(rolling,floor,root/"partial",False)
            finally:
                os.chdir(old)

    def test_mode_fail_closed(self):
        from apply_auto_promotion import effective_mode
        for value in (None,"","dry-run","true","APPLY","apply ","unknown"):
            self.assertEqual(effective_mode(value,"schedule",MAIN),"dry-run")
        for event in ("pull_request","push","pull_request_target"):
            self.assertEqual(effective_mode("apply",event,MAIN),"dry-run")
        self.assertEqual(effective_mode("apply","schedule","refs/heads/feature"),"dry-run")
        self.assertEqual(effective_mode("apply","schedule",MAIN,False),"dry-run")
        self.assertEqual(effective_mode("apply","schedule",MAIN),"apply")
        self.assertEqual(effective_mode("apply","workflow_dispatch",MAIN),"apply")

    def test_same_run_publication_binds_new_main_and_seal(self):
        from apply_auto_promotion import publish_validated
        receipt={"applied_state_commit":TIP,"validated_dat_sha256":"d"*64,
                 "validated_bundle_sha256":"e"*64,"rolling_sha256":"f"*64}
        with patch.dict(os.environ,{"GITHUB_REF":MAIN,"GITHUB_EVENT_NAME":"schedule"}), \
             patch("apply_auto_promotion.remote_sha",side_effect=lambda ref:{MAIN:NEW,REF:TIP}[ref]), \
             patch("apply_auto_promotion.command") as command:
            publish_validated(Path("/work"),Path("/report"),receipt,NEW)
            self.assertEqual(command.call_count,2)
            self.assertEqual(command.call_args_list[0].args[0][:2],["bash","tools/publish_geosite_release.sh"])
            self.assertEqual(command.call_args_list[1].args[0][:2],["python3","tools/verify_geosite_distribution.py"])
            for call in command.call_args_list:
                env=call.args[2]
                self.assertEqual(env["GITHUB_SHA"],NEW)
                self.assertEqual(env["BUNDLE_SHA"],"e"*64)
                self.assertEqual(env["GEOSITE_ROLLING_ONLY"],"true")
            command.reset_mock()
            command.side_effect=RuntimeError("publish failure")
            with self.assertRaisesRegex(RuntimeError,"publish failure"):
                publish_validated(Path("/work"),Path("/report"),receipt,NEW)
            self.assertEqual(command.call_count,1)

    def test_schedule_alert_and_cap_contract(self):
        workflow=(Path(__file__).resolve().parents[1]/".github/workflows/blank.yml").read_text()
        alert=workflow.split("  schedule-alert:\n",1)[1]
        self.assertIn("auto-promotion]",alert.split("    if:",1)[0])
        self.assertIn("contains(needs.*.result, 'failure')",alert)
        self.assertNotIn("gh workflow run blank.yml",workflow)
        self.assertIn("vars.AUTOPROMOTION_MODE",workflow)
        self.assertNotIn("inputs.auto_promotion_apply",workflow)
