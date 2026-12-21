import json
import os
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
import unittest
from datetime import date,datetime,timedelta,timezone
from apply_auto_promotion import plan,digest,MAIN,REF,mark_applied,apply_files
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

def daily_state(*hosts):
    saved = state(*hosts)
    saved["schema_version"] = 2
    saved["daily_plan"] = {"cycle_key": WEEK.isoformat(), "candidates": sorted(hosts)}
    for record in saved["domains"].values():
        record["cycle_key"] = WEEK.isoformat()
        record["success_receipts"] = [cycle(0, interval=1), cycle(1, interval=1)]
        for proof in record["success_receipts"]:
            proof["cycle_key"] = proof["week_key"]
            proof["checked_at"] = proof["cycle_key"] + "T01:00:00+00:00"
    return saved


def proposal(s,c=None):
    return plan(s,c or categories(),{},{"habr.com","4pda.to"},set(),{},WEEK.isoformat(),
                root_for=lambda h:"example.net" if h.endswith(".example.net") else h)

class PromotionTest(unittest.TestCase):
    def test_promotion_receipt_is_canonical_json(self):
        from apply_auto_promotion import write_promotion_receipt
        from promotion_transaction_journal import canonical
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "receipt.json"
            receipt = {"z": "данные", "a": [1, True]}
            write_promotion_receipt(path, receipt)
            self.assertEqual(path.read_bytes(), canonical(receipt))
    def test_saved_daily_evidence_expires_at_utc_date_change(self):
        host = "api.example.net"
        saved = state(host)
        record = saved["domains"][host]
        record["cycle_key"] = WEEK.isoformat()
        record["success_receipts"] = [cycle(0, interval=1), cycle(1, interval=1)]
        for proof in record["success_receipts"]:
            proof["cycle_key"] = proof["week_key"]
            proof["checked_at"] = proof["cycle_key"] + "T01:00:00+00:00"

        options = {"daily": True, "root_for": lambda _: "example.net"}
        same_day = plan(saved, categories(), {}, set(), set(), {}, WEEK.isoformat(), **options)
        self.assertEqual([op["rule"] for op in same_day["promotions"]], ["full:" + host])
        next_day = (WEEK + timedelta(days=1)).isoformat()
        stale = plan(saved, categories(), {}, set(), set(), {}, next_day, **options)
        self.assertEqual(stale["promotions"], [])
        self.assertEqual(stale["holds"], [{"host": host, "reason": "stale_cycle"}])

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
    def test_native_admission_uses_current_policy_and_independent_ip_classification(self):
        from copy import deepcopy
        from domain_verification_state import promotion_eligibility, verified_cycle
        host = "api.example.net"
        saved = daily_state(host)
        row = saved["domains"][host]
        for c in row["success_receipts"]:
            c["reasons"] = ["corporate_san_or_seed"]
            c["research"] = {"seeds": ["seed.example.net"], "signals": ["CT_SAN"]}
        row["source"] = "corporate_audit"
        def propose(s, seeds):
            return plan(s, categories(), {}, set(), seeds, {}, WEEK.isoformat(), daily=True,
                        root_for=lambda h: h)
        self.assertEqual(promotion_eligibility(row, seeds=set(), traffic={}), "verified_no_direct_reason")
        self.assertFalse(propose(saved, set())["promotions"])
        self.assertEqual(len(propose(saved, {"seed.example.net"})["promotions"]), 1)
        for ip in ("10.0.0.1", "100.64.0.1", "ff02::1", "2001:db8::1"):
            bad = deepcopy(saved)
            receipt = bad["domains"][host]["success_receipts"][-1]
            receipt["asns"]["2"]["ip"] = ip
            receipt["public_ips"] = [ip]  # Stored evidence cannot supply trusted address policy.
            self.assertFalse(verified_cycle(receipt, {"ALIVE_RU"}, True))
            self.assertFalse(propose(bad, {"seed.example.net"})["promotions"])
        good = deepcopy(saved)
        good["domains"][host]["success_receipts"][-1]["asns"]["2"]["ip"] = "2606:4700:4700::1111"
        self.assertEqual(len(propose(good, {"seed.example.net"})["promotions"]), 1)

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
                "data/domain-verification-state.json":'{"schema_version":1,"domains":{}}\n',
                "local/ru.txt":"# seed\n",
                "data/v11-approved-effective-ru.txt":"# seed\n",
                "data/v11-external-domain-review.tsv":"# none\n",
                "data/corporate_discovery_seeds.tsv":"Example\tseed.example.net\n",
                "internal/ruunregistered/domains.go":"package ruunregistered\nvar domains = [...]string{\n\"unregistered.example.net\",\n}\nvar autoVerifiedFullLosses = [...]string{\n}\n",
                "internal/ruretired/icq.go":"package ruretired\nvar icqNames = [...]string{\n\"retired.example.net\",\n}\n",
                "internal/ruretired/parked.go":"package ruretired\nvar parkedNames = [...]string{\n\"parked.example.net\",\n}\nvar unicodeAliases = [...]string{\n\"кредит.fun\",\n}\n",
                "tests/routing_assertions.yaml":"{}"
            }.items():
                path=work/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text(content)
            run("add",".",cwd=work);run("commit","-m","base",cwd=work)
            base=run("rev-parse","HEAD",cwd=work)
            run("remote","add","origin",str(remote),cwd=work);run("push","origin","main",cwd=work)
            s=daily_state("api.example.net")
            old=os.getcwd()
            try:
                os.chdir(work)
                from apply_auto_promotion import remote_sha
                tip=state_commit(base,s)
                run("push","origin",tip+":"+REF,cwd=work)
                rolling=root/"rolling.dat";floor=root/"floor.dat"
                rolling.write_bytes(b"rolling");floor.write_bytes(b"floor")
                import promotion_transaction_journal as journal
                dat=journal.digest(b"fixture dat")
                def seal_fixture(_work,output,expected):
                    bundle=output/"validated-bundle"
                    bundle.mkdir()
                    names={"geosite_RU.dat","geosite_RU.dat.sha256sum","geosite_RU_categories.txt",
                           "geosite_RU_hydra_appended_categories.txt","geosite_RU_new_sources.txt",
                           "geosite_srs.sha256sum","geosite_mrs.sha256sum"}
                    names.update(f"geosite_{c}.{ext}" for c in CATEGORIES for ext in ("srs","mrs"))
                    for name in names:
                        (bundle/name).write_bytes(name.encode())
                    (bundle/"geosite_RU.dat").write_bytes(b"fixture dat")
                    (bundle/"geosite_RU.dat.sha256sum").write_text(dat+"  geosite_RU.dat\n")
                    raw="".join(journal.digest((bundle/n).read_bytes())+"  "+n+"\n" for n in sorted(names)).encode()
                    (bundle/journal.SEAL).write_bytes(raw)
                    return journal.digest(raw)
                # Network delivery is mocked; all journal and ref writes use the
                # actual temporary bare Git server.
                def publish_fixture(_work,_output,receipt,commit):
                    run("push","origin",commit+":"+journal.RELEASE,cwd=work)
                    run("push","origin",commit+":"+journal.ROLLING_TAG,cwd=work)
                def snapshot_delivery(record,*args):
                    return dict(release_id=1,release_commit=record["target_main"],tag_commit=record["target_main"])
                with patch.dict(os.environ,{"GITHUB_REF":MAIN,"GITHUB_EVENT_NAME":"schedule","GITHUB_SHA":base,
                                             "GITHUB_RUN_ID":"123","GITHUB_RUN_ATTEMPT":"1",
                                             "GITHUB_REPOSITORY":"fixture/repo","GITHUB_STEP_SUMMARY":str(root/"summary")}), \
                     patch("apply_auto_promotion.snapshot",return_value=(s,tip)), \
                     patch("apply_auto_promotion.parse_dat",return_value=categories()), \
                     patch("apply_auto_promotion.load",return_value={"must_match_ru":[]}), \
                     patch("apply_auto_promotion.plan",return_value=plan(s,categories(),{},set(),set(),{},WEEK.isoformat(),daily=True,root_for=lambda _: "example.net")), \
                     patch("apply_auto_promotion.validate_build",return_value=dat), \
                     patch("apply_auto_promotion.seal_bundle",side_effect=seal_fixture), \
                     patch("apply_auto_promotion.publish_validated",side_effect=publish_fixture) as publish, \
                     patch.multiple(journal,
                         orchestrator_capture_baseline=Mock(return_value={
                             "release_id":1,"tag_commit":base,"release_commit":base,
                             "assets":dict.fromkeys(("geosite_RU.dat","geosite_RU.dat.sha256sum",
                                "geosite_RU_categories.txt","geosite_RU_hydra_appended_categories.txt",
                                "geosite_RU_new_sources.txt"),journal.digest(b"rolling"))}),
                         capture_baseline=Mock(return_value={
                             "release_id":1,"tag_commit":base,"release_commit":base,
                             "assets":dict.fromkeys(("geosite_RU.dat","geosite_RU.dat.sha256sum",
                                "geosite_RU_categories.txt","geosite_RU_hydra_appended_categories.txt",
                                "geosite_RU_new_sources.txt"),journal.digest(b"rolling"))}),
                         orchestrator_persist_prepared=Mock(side_effect=lambda record,bundle,activate=False: journal.persist_prepared(record,bundle,activate=activate)),
                         orchestrator_apply_active=Mock(side_effect=journal.apply_active),
                         orchestrator_complete_active=Mock(side_effect=journal.complete_active),
                         delivery_snapshot=Mock(side_effect=snapshot_delivery),
                         verify_distribution=Mock(return_value={"release":43,"cdn":38})):
                    captured = StringIO()
                    # Isolated real bare Git refs: an eligible validation
                    # failure must propagate and never reach atomic apply.
                    with patch("apply_auto_promotion.validate_build", side_effect=ValueError("fixture input unavailable")):
                        with self.assertRaisesRegex(ValueError, "fixture input unavailable"):
                            execute(rolling,floor,root/"failed-validation",True)
                    self.assertEqual(remote_sha(MAIN),base)
                    self.assertEqual(remote_sha(REF),tip)
                    self.assertIsNone(journal.remote_sha(journal.ACTIVE))
                    self.assertTrue((root/"failed-validation"/"auto-promotion.json").is_file())
                    publish.assert_not_called()
                    # An unfinished ACTIVE blocks before validation, even
                    # when the current reviewed bytes are independently available.
                    run("push","origin",base+":"+journal.ACTIVE,cwd=work)
                    with patch("apply_auto_promotion.validate_build") as rebuild:
                        with self.assertRaisesRegex(ValueError, "unfinished promotion transaction"):
                            execute(rolling,floor,root/"blocked-active",True)
                        rebuild.assert_not_called()
                    self.assertEqual(journal.remote_sha(journal.ACTIVE),base)
                    self.assertEqual(remote_sha(MAIN),base)
                    self.assertEqual(remote_sha(REF),tip)
                    publish.assert_not_called()
                    # Clean up only the disposable fixture's synthetic ref.
                    run("push","origin",":"+journal.ACTIVE,cwd=work)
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
                    applied=json.loads((root/"apply"/"auto-promotion.json").read_text())
                    self.assertIsNone(journal.remote_sha(journal.ACTIVE))
                    self.assertEqual(journal.remote_sha(journal.COMPLETED+applied["transaction_id"]),applied["completion_commit"])
                    import json
                    recorded=json.loads(git("show",state_tip+":data/domain-verification-state.json"))
                    self.assertEqual(recorded["domains"]["api.example.net"]["applied_commit"],main)
                    self.assertEqual(recorded["domains"]["api.example.net"]["quarantine_status"],"promoted")
                    self.assertIn("full:api.example.net",git("show",main+":local/ru.txt"))
                    self.assertEqual(git("diff","--name-only",tip,state_tip),"data/domain-verification-state.json")
                    from apply_auto_promotion import reconcile_receipts
                    self.assertEqual(reconcile_receipts(main,recorded),
                                     {WEEK.isoformat(): {"promotions": 1, "exclusions": 0}})
                    from augment_weekly_vpn_plan import snapshot
                    with patch.dict(os.environ,{"GITHUB_SHA":main,"GITHUB_EVENT_NAME":"workflow_dispatch",
                                               "FULL_WEEKLY_RUN":"false","WEEKLY_CYCLE_DATE":WEEK.isoformat()}), \
                         patch("apply_auto_promotion.datetime") as clock, \
                         patch("apply_auto_promotion.snapshot",wraps=snapshot), \
                         patch("apply_auto_promotion.plan",side_effect=lambda *a,**kw: plan(*a,**{**kw,"root_for":lambda _: "example.net"})), \
                         patch("apply_auto_promotion.validate_build") as rebuild, \
                         redirect_stdout(captured):
                        clock.now.return_value=datetime.combine(WEEK,datetime.min.time(),tzinfo=timezone.utc)
                        execute(rolling,floor,root/"retry",True)
                        rebuild.assert_not_called()
                    self.assertIn("AUTO_PROMOTION no eligible changes; no refs written",captured.getvalue())
                    retry=json.loads((root/"retry"/"auto-promotion.json").read_text())
                    self.assertEqual(retry["promotions"],[])
                    self.assertEqual(retry["exclusions"],[])
                    self.assertEqual(retry["previous_cycle_usage"],{"promotions":1,"exclusions":0})
                    self.assertEqual(remote_sha(MAIN),main)
                    self.assertEqual(remote_sha(REF),state_tip)
                    publish.assert_called_once()
                    with self.assertRaisesRegex(ValueError,"incomplete main -> state"):
                        reconcile_receipts(main,s)
                    with patch.dict(os.environ,{"GITHUB_SHA":main}), patch("apply_auto_promotion.snapshot",return_value=(s,state_tip)), \
                         patch("apply_auto_promotion.plan",side_effect=AssertionError("must detect partial before planning")):
                        with self.assertRaisesRegex(ValueError,"incomplete main -> state"):
                            execute(rolling,floor,root/"partial",False)
            finally:
                os.chdir(old)

    def test_shared_go_dat_inventory_for_promotion_and_shadows(self):
        import json
        from apply_auto_promotion import execute
        from build_geosite_srs import parse_dat
        from locked_geosite_inputs import compiled_locked_cli
        from test_build_geosite_srs import site, legacy_parse_dat
        fixture=b"".join(site(c, [(2 if c=="RU" else 3, "ru" if c=="RU" else "blocked.example", b"")])
                         for c in sorted(CATEGORIES))
        decoder=compiled_locked_cli()[1]
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            rolling=root/"rolling.dat"
            rolling.write_bytes(fixture)
            registry=root/"registry.json"
            registry.touch()
            expected=legacy_parse_dat(rolling)
            with patch.dict(os.environ,{"GITHUB_EVENT_NAME":"pull_request", "GITHUB_REF":"refs/heads/topic",
                                       "WEEKLY_CYCLE_DATE":WEEK.isoformat(), "AUTOPARKING_MODE":"shadow"}, clear=True), \
                 patch("apply_auto_promotion.snapshot",return_value=(state(),TIP)), \
                 patch("apply_auto_promotion.remote_sha",return_value=BASE), \
                 patch("apply_auto_promotion.reconcile_receipts",return_value={}), \
                 patch("discover_corporate_domains.load_seeds",return_value=[]), \
                 patch("apply_auto_promotion.read_reviews",return_value={}), \
                 patch("apply_auto_promotion.excluded_names",return_value=set()), \
                 patch("apply_auto_promotion.traffic_candidates",return_value={}), \
                 patch("apply_auto_promotion.load",return_value={"must_match_ru":[]}), \
                 patch("apply_auto_promotion.RETIREMENT_PATH",registry), \
                 patch("apply_auto_promotion.read_retirement_registry",return_value={}), \
                 patch("apply_auto_promotion.parse_dat",wraps=parse_dat) as reader, \
                 patch("apply_auto_promotion.plan",wraps=plan) as planner, \
                 patch("apply_auto_promotion.recovery_shadow_plan",return_value={"proposals":[],"holds":[],"authorization":False}) as recovery, \
                 patch("apply_auto_promotion.shadow_plan",return_value={"proposals":[],"holds":[],"authorization":False}) as retirement, \
                 patch("apply_auto_promotion.validate_build") as build:
                reader.side_effect=lambda path, **_: legacy_parse_dat(path)
                execute(rolling,rolling,root/"legacy")
                reader.assert_called_once_with(rolling,go_binary=None)
                reader.side_effect=None
                reader.reset_mock()
                execute(rolling,rolling,root/"go",dat_decoder=decoder)
                reader.assert_called_once_with(rolling,go_binary=decoder)
                observed=planner.call_args.args[1]
                self.assertEqual(observed,expected)
                self.assertIs(recovery.call_args.args[2],observed)
                self.assertIs(retirement.call_args.args[1],observed)
                self.assertEqual(json.loads((root/"legacy/auto-promotion.json").read_text()),
                                 json.loads((root/"go/auto-promotion.json").read_text()))
                planner.reset_mock()
                rolling.write_bytes(fixture[:-1])
                with self.assertRaises(ValueError):
                    execute(rolling,rolling,root/"bad",dat_decoder=decoder)
                self.assertFalse((root/"bad").exists())
                rolling.write_bytes(fixture)
                with self.assertRaises(OSError):
                    execute(rolling,rolling,root/"missing",dat_decoder=root/"missing-decoder")
                self.assertFalse((root/"missing").exists())
                planner.assert_not_called()
                build.assert_not_called()

    def test_manual_saved_state_fails_closed_before_planning_or_writes(self):
        from apply_auto_promotion import execute, validate_saved_state
        import copy
        valid = daily_state("api.example.net")
        validate_saved_state(valid,TIP,WEEK.isoformat())
        malformed = copy.deepcopy(valid)
        malformed["domains"]["api.example.net"]["last_asns"] = ["1"]
        bad_date = copy.deepcopy(valid)
        bad_date["daily_plan"]["cycle_key"] = "not-a-date"
        no_lock = copy.deepcopy(valid)
        del no_lock["daily_plan"]
        future = copy.deepcopy(valid)
        future["domains"]["api.example.net"]["cycle_key"] = (WEEK+timedelta(days=1)).isoformat()
        stale = copy.deepcopy(valid)
        stale["daily_plan"]["cycle_key"] = (WEEK-timedelta(days=1)).isoformat()
        for saved,tip,cycle_date in (
            (valid,None,WEEK.isoformat()),
            (state("api.example.net"),TIP,WEEK.isoformat()),
            (malformed,TIP,WEEK.isoformat()),
            (bad_date,TIP,WEEK.isoformat()),
            (no_lock,TIP,WEEK.isoformat()),
            (future,TIP,WEEK.isoformat()),
            (stale,TIP,WEEK.isoformat()),
            (valid,TIP,(WEEK-timedelta(days=1)).isoformat()),
        ):
            with self.subTest(saved=saved,tip=tip,cycle_date=cycle_date), \
                 patch.dict(os.environ,{"GITHUB_REF":MAIN,"GITHUB_EVENT_NAME":"workflow_dispatch",
                                        "FULL_WEEKLY_RUN":"false","WEEKLY_CYCLE_DATE":cycle_date}), \
                 patch("apply_auto_promotion.datetime") as clock, \
                 patch("apply_auto_promotion.snapshot",return_value=(saved,tip)), \
                 patch("apply_auto_promotion.remote_sha") as refs, \
                 patch("apply_auto_promotion.plan") as planner, \
                 patch("apply_auto_promotion.journal.orchestrator_apply_active") as push, \
                 patch("apply_auto_promotion.publish_validated") as publish:
                clock.now.return_value=datetime.combine(WEEK,datetime.min.time(),tzinfo=timezone.utc)
                with self.assertRaises(ValueError):
                    execute(Path("rolling"),Path("floor"),Path("output"),True)
                refs.assert_not_called()
                planner.assert_not_called()
                push.assert_not_called()
                publish.assert_not_called()

    def test_manual_full_apply_requires_current_state(self):
        from apply_auto_promotion import execute
        env = {"GITHUB_EVENT_NAME":"workflow_dispatch", "GITHUB_REF":MAIN,
               "FULL_WEEKLY_RUN":"true", "AUTOPARKING_MODE":"shadow",
               "WEEKLY_CYCLE_DATE":datetime.now(timezone.utc).date().isoformat()}
        with patch.dict(os.environ, env), \
             patch("apply_auto_promotion.snapshot", return_value=({"daily_plan":{}},TIP)), \
             patch("apply_auto_promotion.validate_saved_state", side_effect=ValueError("state checked")) as validate_state:
            with self.assertRaisesRegex(ValueError, "state checked"):
                execute(Path("rolling"),Path("floor"),Path("output"),True)
            validate_state.assert_called_once()

    def test_manual_full_does_not_force_dry_run(self):
        workflow=(Path(__file__).resolve().parents[1]/".github/workflows/blank.yml").read_text()
        job=workflow.split("  auto-promotion:\n",1)[1]
        step=job.split("- name: Plan and validate exact promotion",1)[1].split("      - ",1)[0]
        self.assertNotIn("--dry-run",step)
        self.assertIn("vars.AUTOPROMOTION_MODE",step)
        self.assertIn("PROMOTION_EVIDENCE_READY",step)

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

    def test_parking_validate_is_explicit_read_only_even_with_ordinary_apply(self):
        from apply_auto_promotion import effective_mode,parking_validation_ready,execute,MAIN
        from unittest.mock import patch
        import os
        from pathlib import Path
        for event in ("schedule","workflow_dispatch","pull_request"):
            self.assertEqual(effective_mode("apply",event,MAIN,True,parking="validate"),"dry-run")
        self.assertTrue(parking_validation_ready("validate","schedule",MAIN,True))
        for mode,event,ref,ready in (("shadow","schedule",MAIN,True),("validate","workflow_dispatch",MAIN,True),
                                     ("validate","schedule","refs/heads/feature",True),("validate","schedule",MAIN,False)):
            self.assertFalse(parking_validation_ready(mode,event,ref,ready))
        with self.assertRaises(ValueError):
            effective_mode("apply","schedule",MAIN,True,parking="apply")
        with patch.dict(os.environ,{"AUTOPARKING_MODE":"validate"}),patch("apply_auto_promotion.snapshot") as snapshot:
            with self.assertRaisesRegex(ValueError,"all-operations dry-run"):
                execute(Path("rolling"),Path("floor"),Path("output"),True)
            snapshot.assert_not_called()

    def test_same_run_publication_binds_new_main_and_seal(self):
        from apply_auto_promotion import publish_validated
        receipt={"applied_state_commit":TIP,"validated_dat_sha256":"d"*64,
                 "validated_bundle_sha256":"e"*64,"rolling_sha256":"f"*64,"transaction_id":"9"*64}
        with patch.dict(os.environ,{"GITHUB_REF":MAIN,"GITHUB_EVENT_NAME":"schedule"}), \
             patch("apply_auto_promotion.remote_sha",side_effect=lambda ref:{MAIN:NEW,REF:TIP}[ref]), \
             patch("apply_auto_promotion.command") as command:
            publish_validated(Path("/work"),Path("/report"),receipt,NEW)
            self.assertEqual(command.call_count,1)
            self.assertEqual(command.call_args_list[0].args[0][:2],["bash","tools/publish_geosite_release.sh"])
            for call in command.call_args_list:
                env=call.args[2]
                self.assertEqual(env["GITHUB_SHA"],NEW)
                self.assertEqual(env["BUNDLE_SHA"],"e"*64)
                self.assertEqual(env["GEOSITE_ROLLING_ONLY"],"true")
                self.assertEqual(env["GEOSITE_PROMOTION_TRANSACTION"],"9"*64)
            command.reset_mock()
            command.side_effect=RuntimeError("publish failure")
            with self.assertRaisesRegex(RuntimeError,"publish failure"):
                publish_validated(Path("/work"),Path("/report"),receipt,NEW)
            self.assertEqual(command.call_count,1)

    def test_schedule_alert_and_cap_contract(self):
        workflow=(Path(__file__).resolve().parents[1]/".github/workflows/blank.yml").read_text()
        alert=workflow.split("  schedule-alert:\n",1)[1]
        needs=alert.split("    needs: [",1)[1].split("]",1)[0]
        self.assertTrue({"auto-promotion","official-endpoints","maintenance-dossier","maintenance-draft"}
                        <= {name.strip() for name in needs.split(",")})
        self.assertIn("contains(needs.*.result, 'failure')",alert)
        self.assertNotIn("gh workflow run blank.yml",workflow)
        self.assertIn("vars.AUTOPROMOTION_MODE",workflow)
        self.assertNotIn("inputs.auto_promotion_apply",workflow)


class PromotionValidationEnvironmentTest(unittest.TestCase):
    # Use the actual production assertions and the same three fixture tests
    # that failed on 2026-12-07, not a mock of the assertions themselves.
    FIXTURE_TESTS = (
        "test_build_geosite_mrs.GeoSiteMrsTest.test_canonical_checksum_manifest_and_file_set",
        "test_build_geosite_mrs.GeoSiteMrsTest.test_late_round_trip_failure_does_not_publish_partial_results",
        "test_build_geosite_srs.GeoSiteSrsTest.test_roundtrip_checksum_and_unexpected_assets",
    )
    PRODUCTION = {
        "GEOSITE_ROUTING_ASSERTIONS": "tests/routing_assertions.yaml",
        "GEOSITE_EXPECTED_RU_ADDITIONS": "full:production.example",
        "GEOSITE_ROLLING_ONLY": "true",
        "GEOSITE_REPLAY_DIR": "/production/replay",
        "GEOSITE_INPUT_DELTA": "/production/foreign-delta",
        "GEOSITE_CATEGORY_DELTA": "/production/foreign-delta",
        "GEOSITE_REPLAY_FLOOR": "/production/floor.dat",
        "GEOSITE_WEEKLY_GATE_TEST": "1",
        "GEOSITE_URL": "https://production.example/geosite.dat",
        "HYDRA_GEOSITE_URL": "https://production.example/hydra.dat",
        "W1ZARDZ_RU_DIRECT_URL": "https://production.example/direct.txt",
        "KYORESUAS_RU_STANDARD_URL": "https://production.example/standard.txt",
        "DAVOYAN_LEGACY_URL": "https://production.example/legacy.txt",
        "INPUT_FILE": "/production/input.dat",
        "HYDRA_INPUT_FILE": "/production/hydra.dat",
        "LOCAL_RU_INPUT_FILE": "/production/ru.txt",
        "LOCAL_BLOCK_INPUT_FILE": "/production/block.txt",
        "OUTPUT_FILE": "/production/output.dat",
        "OUTPUT_SHA_FILE": "/production/output.sha",
        "CATEGORY_FILE": "/production/categories.txt",
        "HYDRA_APPEND_FILE": "/production/hydra.txt",
        "NEW_SOURCES_REPORT_FILE": "/production/sources.txt",
        "RU_APPROVED_MANIFEST": "/production/approved.txt",
        "RU_REVIEW_DECISIONS": "/production/reviews.tsv",
        "RU_SUPPRESSED_ROOTS_REPORT": "/production/suppressed.tsv",
        "MIN_RU_RULES": "800",
        "NUMBERED_RELEASE": "v11.21",
        "NUMBERED_DAT_SHA": "a" * 64,
        "RELEASE_FLOOR_TAG": "v11.5",
        "RELEASE_FLOOR_SHA256": "b" * 64,
        "FULL_WEEKLY_RUN": "true",
        "WEEKLY_CYCLE_DATE": "2026-12-07",
        "PROMOTION_EVIDENCE_READY": "true",
        "AUTOPROMOTION_MODE": "apply",
        "LIVE_SOURCES_FRESH": "true",
        "CANDIDATE_SHA": "c" * 64,
        "ROLLING_SHA": "d" * 64,
        "BUNDLE_SHA": "e" * 64,
        "RECOVERY_SHA": "f" * 64,
    }

    def test_validate_build_delegates_to_exact_candidate(self):
        from apply_auto_promotion import validate_build
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            rolling, floor, manifest = (root / name for name in ("rolling.dat", "floor.dat", "receipt.json"))
            for durable in (False, True):
                with patch.dict(os.environ, self.PRODUCTION), \
                     patch("apply_auto_promotion.command") as command, \
                     patch("apply_auto_promotion.subprocess.check_output", return_value="a" * 64 + "\n") as native:
                    self.assertEqual(validate_build(root, rolling, floor, manifest, require_durable=durable), "a" * 64)
                    command.assert_called_once()
                    self.assertEqual(command.call_args.args[0], ["go", "build", "-o", ".promotion-delta", "./tools/geosite-delta"])
                    self.assertEqual(command.call_args.args[1], root)
                    self.assertEqual(command.call_args.args[2]["GOTOOLCHAIN"], "local")
                    self.assertEqual(command.call_args.args[2]["GOWORK"], "off")
                    args = ["./.promotion-delta", "promotion-validation", str(rolling), str(floor), str(manifest)]
                    if durable:
                        args.append("--require-durable")
                    self.assertEqual(native.call_args.args[0], args)
                    self.assertEqual(native.call_args.kwargs["cwd"], root)
                    self.assertEqual(native.call_args.kwargs["env"]["GEOSITE_ROUTING_ASSERTIONS"], self.PRODUCTION["GEOSITE_ROUTING_ASSERTIONS"])

    def test_validate_build_runs_previous_failing_fixtures_with_polluted_parent(self):
        import shlex
        import shutil
        import subprocess
        from locked_geosite_inputs import compiled_locked_cli
        repo = Path(__file__).resolve().parents[1]
        assertions = repo / "tests/routing_assertions.yaml"
        binary = compiled_locked_cli()[1]
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "geosite_RU.dat").write_bytes(b"fixture")
            (root / "tools/utls-probe").mkdir(parents=True)
            stubs = root / "bin"
            stubs.mkdir()
            def stub(path, body):
                path.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
                path.chmod(0o755)
            stub(root / ".promotion-delta", 'if [ "${1:-}" = "run-py-tests" ]; then exec python3 -m unittest; fi\nexit 0')
            stub(stubs / "bash", "exit 0")
            go = shutil.which("go")
            self.assertIsNotNone(go)
            stub(stubs / "go", f'case "$PWD" in {shlex.quote(str(root))}|{shlex.quote(str(root / "tools/utls-probe"))}) exit 0;; esac\nexec {shlex.quote(go)} "$@"')
            python = shutil.which("python3")
            argv = [python, "-m", "unittest", "-v", *self.FIXTURE_TESTS]
            marker = root / "fixture-passed"
            stub(stubs / "python3", f'cd {shlex.quote(str(repo / "tools"))}\n{shlex.join(argv)}\ntouch {shlex.quote(str(marker))}')
            parent = dict(self.PRODUCTION, GEOSITE_ROUTING_ASSERTIONS=str(assertions))
            with patch.dict(os.environ, parent):
                broken = subprocess.run(argv, cwd=repo / "tools", env=os.environ.copy(), capture_output=True, text=True, timeout=60)
                self.assertNotEqual(broken.returncode, 0)
                self.assertIn("FAILED (errors=3)", broken.stderr)
                self.assertIn("missing RU coverage", broken.stderr)
                result = subprocess.run([binary, "promotion-validation", "rolling.dat", "floor.dat", "receipt.json"], cwd=root,
                    env=dict(os.environ, PATH=str(stubs) + os.pathsep + os.environ["PATH"]), capture_output=True, text=True, timeout=120)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue(marker.is_file())
                self.assertIn("Ran 3 tests", result.stderr)
                for name in self.FIXTURE_TESTS:
                    self.assertIn(name.rsplit(".", 1)[1], result.stderr)
                self.assertEqual(os.environ["GEOSITE_ROUTING_ASSERTIONS"], str(assertions))
            print("[TEST] Auto-Promotion environment regression: all 3 original SRS/MRS fixtures passed")


class LegacyStateDryRunTest(unittest.TestCase):
    def test_actual_schema2_dead_ends_are_readable_but_not_actionable(self):
        import json
        from domain_verification_state import validate
        path=Path(__file__).resolve().parent.parent/"tests/fixtures/p03-state-schema2-2026-12-09.json"
        s=json.loads(path.read_text())
        validate(s)
        p=plan(s,categories(),{},set(),set(),{},"2026-12-09",daily=True,root_for=lambda h:h)
        self.assertEqual(p["promotions"],[])
        self.assertEqual(p["exclusions"],[])


class DiscoveryShadowTest(unittest.TestCase):
    def test_trusted_ca_is_report_only(self):
        from discovery_shadow import shadow_candidates, REASON
        from domain_verification_state import reason_set, ALLOWED_DIRECT_REASONS
        host = "api.example.net"
        saved = daily_state(host)
        record = saved["domains"][host]
        for proof in record["success_receipts"]:
            proof["reasons"] = []
        args = (categories(), {}, set(), set(), {}, WEEK.isoformat())
        before = plan(saved, *args, daily=True)
        self.assertFalse(before["promotions"])
        self.assertFalse(shadow_candidates(saved, WEEK.isoformat()))
        for proof in record["success_receipts"]:
            for evidence in proof["asns"].values():
                evidence["first_tls_trust_store"] = "russian_trusted_ca"
        after = plan(saved, *args, daily=True)
        self.assertEqual(before, after)
        shadow = shadow_candidates(saved, WEEK.isoformat(), after["promotions"])
        self.assertEqual([row["host"] for row in shadow], [host])
        self.assertEqual(shadow[0]["reason"], REASON)
        self.assertFalse(shadow[0]["production_authorization"])
        self.assertNotIn(REASON, ALLOWED_DIRECT_REASONS)
        proof = record["success_receipts"][-1]
        proof["reasons"] = [REASON]
        self.assertFalse(reason_set(host, proof, record["source"], set(), {}))
        self.assertFalse(plan(saved, *args, daily=True)["promotions"])
        proof["asns"]["2"]["first_tls_trust_store"] = "system"
        self.assertFalse(shadow_candidates(saved, WEEK.isoformat()))



class PromotionReuseTest(unittest.TestCase):
    def setUp(self):
        from hashlib import sha256
        env=patch.dict(os.environ,GITHUB_SHA="a"*40,GEOSITE_PROMOTION_DELTA_SHA256=sha256(b"binary").hexdigest())
        env.start()
        self.addCleanup(env.stop)

    def test_reuses_binary_only_when_sources_match(self):
        from apply_auto_promotion import validate_build
        with TemporaryDirectory() as tmp:
            root=Path(tmp); binary=root/"original"; binary.write_bytes(b"binary")
            with patch("apply_auto_promotion.reusable_delta",return_value=True), \
                 patch("apply_auto_promotion.command") as build, \
                 patch("apply_auto_promotion.subprocess.check_output",return_value="abc\n"):
                self.assertEqual(validate_build(root,"rolling","floor","manifest",dat_decoder=binary),"abc")
                self.assertEqual((root/".promotion-delta").read_bytes(),b"binary")
                build.assert_not_called()
            with patch("apply_auto_promotion.reusable_delta",return_value=False), \
                 patch("apply_auto_promotion.command") as build, \
                 patch("apply_auto_promotion.subprocess.check_output",return_value="abc\n"):
                validate_build(root,"rolling","floor","manifest",dat_decoder=binary)
                build.assert_called_once()

    def test_reusable_delta_rejects_changed_and_untracked_sources(self):
        from apply_auto_promotion import reusable_delta
        from types import SimpleNamespace
        with TemporaryDirectory() as tmp:
            root=Path(tmp); binary=root/"delta"; binary.write_bytes(b"bin")
            self.assertFalse(reusable_delta(root,binary))
            binary.write_bytes(b"binary")
            with patch("apply_auto_promotion.subprocess.check_output",side_effect=["a"*40,b"",b""]) as output, \
                 patch("apply_auto_promotion.subprocess.run",return_value=SimpleNamespace(returncode=0)):
                self.assertTrue(reusable_delta(root,binary))
                self.assertIn("data/retired-domains.json",output.call_args.args[0])
            with patch("apply_auto_promotion.subprocess.check_output",side_effect=["a"*40,b"new.go\n"]), \
                 patch("apply_auto_promotion.subprocess.run",return_value=SimpleNamespace(returncode=0)):
                self.assertFalse(reusable_delta(root,binary))
            with patch("apply_auto_promotion.subprocess.check_output",return_value="a"*40), \
                 patch("apply_auto_promotion.subprocess.run",return_value=SimpleNamespace(returncode=1)):
                self.assertFalse(reusable_delta(root,binary))

class PromotionReceiptBatchTest(unittest.TestCase):
    def test_native_receipts_are_passed_to_shared_history(self):
        from apply_auto_promotion import reconcile_receipts, RECEIPT_DIR
        path=RECEIPT_DIR+"/"+"a"*40+".json"; commit="b"*40
        payload=json.dumps([dict(path=path,commit=commit,content='{"value":1}')])
        history=dict(generations={},recoveries={},usage={"cycle":{"promotions":1}})
        with patch("apply_auto_promotion.subprocess.check_output",return_value=payload) as native, \
             patch("apply_auto_promotion.journal.journal_release",return_value=history) as journal, \
             patch("apply_auto_promotion.git",return_value=""):
            self.assertEqual(reconcile_receipts("c"*40,{},dat_decoder=Path("delta")),history["usage"])
            self.assertEqual(journal.call_args.kwargs["receipts"],[dict(path=path,commit=commit,receipt={"value":1})])
            self.assertEqual(native.call_args.args[0][1:3],["promotion-receipts","list"])

    def test_native_duplicate_paths_fail_closed(self):
        from apply_auto_promotion import reconcile_receipts, RECEIPT_DIR
        row=dict(path=RECEIPT_DIR+"/"+"a"*40+".json",commit="b"*40,content="{}")
        with patch("apply_auto_promotion.subprocess.check_output",return_value=json.dumps([row,row])):
            with self.assertRaises(ValueError):
                reconcile_receipts("c"*40,{},dat_decoder=Path("delta"))
