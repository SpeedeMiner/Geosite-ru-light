import hashlib
import io
import json
import unittest
import zipfile
from unittest.mock import patch

from research_backlog_recovery import restore, recover, NAME
from weekly_vpn_evidence_contract import VERSION


class ResearchRecoveryTest(unittest.TestCase):
    def setUp(self):
        self.repo="owner/project"
        self.tip="b"*40
        self.run=dict(path=".github/workflows/blank.yml",head_branch="main",
                      repository={"full_name":self.repo,"id":42},
                      head_repository={"full_name":self.repo,"id":42},
                      event="schedule",status="completed",conclusion="cancelled",
                      id=123,run_attempt=1,head_sha="a"*40,created_at="2026-12-14T01:00:00Z")
        self.state={"schema_version":2,"domains":{},"daily_plan":{"cycle_key":"2026-12-14","candidates":[]}}
        self.plan=dict(source_run="123",source_attempt="1",source_sha="a"*40,event="schedule",
                       full_weekly_run=False,evidence_contract=VERSION,canary_required=True,
                       tls_trust_store_required=True,cycle_key="2026-12-14",state_tip=self.tip,
                       targets=[],batch_count=0,
                       research_queue={"new.example.net":{"reasons":["corporate_san_or_seed"],
                           "signals":["TLS_SAN"],"seeds":["yandex.ru"],"first_seen_at":"2026-12-14T01:01:00Z"}},
                       scheduler_seen={"new.example.net":"2026-12-14"},scheduler_first_observation={})
    def archive(self):
        b=io.BytesIO()
        with zipfile.ZipFile(b,"w") as z:
            z.writestr("manifest.json",json.dumps(self.plan))
            z.writestr("redirect-rules.txt","")
        raw=b.getvalue()
        a=dict(name=NAME,expired=False,digest="sha256:"+hashlib.sha256(raw).hexdigest(),
               workflow_run=dict(id=123,head_sha="a"*40,head_branch="main",
                                 repository_id=42,head_repository_id=42))
        return raw,a
    def apply(self,**kw):
        raw,a=self.archive()
        args=dict(repo=self.repo,tip=self.tip,cycle="2026-12-15",ancestor=lambda _:True)
        args.update(kw)
        return restore(self.state,raw,a,self.run,**args)
    def test_cancelled_before_reserve_restores_only_research(self):
        out=self.apply()
        self.assertEqual(out["research_queue"],self.plan["research_queue"])
        self.assertEqual(out["scheduler_seen"],self.plan["scheduler_seen"])
        self.assertEqual(out["daily_plan"],self.state["daily_plan"])
        self.assertEqual(out["domains"],{})
        self.assertNotIn("vpn_daily_budget",out)
        self.assertEqual(self.state["domains"],{})
    def test_restored_reasonless_diagnostics_respect_level0(self):
        from augment_weekly_vpn_plan import augment
        from weekly_vpn_daily_budget import KEY, reserve
        hosts={f"probe{i:02}.geosite-fixture.net" for i in range(24)}
        held="probe00.geosite-fixture.net"
        self.plan["research_queue"]={h:dict(reasons=[],signals=["DNS_CNAME"],
            seeds=["yandex.ru"],diagnostic_kind="seed_dependency",dns_checked="yes",
            first_seen_at="2026-12-14T01:01:00Z",first_source="corporate_audit",
            first_seen_quality="observed") for h in hosts}
        self.plan["scheduler_seen"]={h:"2026-12-14" for h in hosts}
        self.state[KEY]=reserve(self.state,self.plan,"c"*64,today="2026-12-14")
        out=self.apply()
        self.assertEqual(out[KEY],self.state[KEY])
        self.assertEqual(out["daily_plan"],self.state["daily_plan"])
        manifest=dict(cycle_key="2026-12-15",event="schedule",targets=[])
        cats={"RU":{"domain_suffix":["ru"]}}
        result=augment(manifest,cats,{},set(),out,{},manual_holds={held})
        self.assertEqual(set(result["research_queue"]),hosts-{held})
        self.assertEqual({r["host"] for r in result["targets"]},hosts-{held})
        self.assertTrue(all(not r["direct_reasons"] for r in result["targets"]))
        self.assertEqual(out["domains"],{})

    def test_recovered_origin_merges_earliest_without_evidence_credit(self):
        host="new.example.net"
        self.state["scheduler_seen"]={host:"2026-12-12"}
        self.state["scheduler_first_observation"]={host:dict(first_seen_at="2026-12-12T00:00:00Z",first_source="external_candidate",first_seen_quality="retained_only")}
        self.plan["scheduler_first_observation"]={host:dict(first_seen_at="2026-12-14T01:01:00Z",first_source="corporate_audit",first_seen_quality="observed")}
        out=self.apply()
        self.assertEqual(out["scheduler_first_observation"][host],dict(first_seen_at="2026-12-12T00:00:00+00:00",first_source="external_candidate",first_seen_quality="retained_only"))
        self.assertEqual(out["scheduler_seen"][host],"2026-12-12")
        self.assertEqual(out["domains"],{})
        self.assertEqual(out["daily_plan"],self.state["daily_plan"])

    def test_reject_stale_tip_attempt_and_untrusted_origin(self):
        with self.assertRaises(ValueError):self.apply(tip="c"*40)
        with self.assertRaises(ValueError):self.apply(ancestor=lambda _:False)
        self.plan["source_attempt"]="2"
        with self.assertRaises(ValueError):self.apply()
        self.plan["source_attempt"]="1"
        self.run["event"]="pull_request"
        with self.assertRaises(ValueError):self.apply()
    def test_corrupt_archive_and_api_failure(self):
        raw,a=self.archive()
        with self.assertRaises(ValueError):
            restore(self.state,raw+b"x",a,self.run,repo=self.repo,tip=self.tip,
                    cycle="2026-12-15",ancestor=lambda _:True)
        with patch.dict("os.environ",{"GITHUB_REPOSITORY":self.repo,"GITHUB_RUN_ID":"999","GITHUB_SHA":"d"*40}), \
             patch("subprocess.run",side_effect=OSError("unavailable")):
            self.assertIs(recover(self.state,self.tip,"2026-12-15"),self.state)
