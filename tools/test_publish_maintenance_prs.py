import os
from pathlib import Path
import unittest
from unittest.mock import patch
import publish_weekly_review as writer
import publish_maintenance_prs as maintenance
import test_publish_weekly_review as weekly_tests

REPORT=maintenance.HEADER+"\nReport only.\n\n## PARKED suffix candidates\n\nNone.\n"

class DossierWriterTest(unittest.TestCase):
    run_git=staticmethod(weekly_tests.ReviewWriterTest.run_git)
    commit_main=weekly_tests.ReviewWriterTest.commit_main
    mock_gh=weekly_tests.ReviewWriterTest.mock_gh

    def setUp(self):
        weekly_tests.ReviewWriterTest.setUp(self)
        self.report.write_text(REPORT)

    def publish(self):
        with patch.dict(os.environ,self.env):
            return maintenance.publish(self.report)

    def tip(self):
        return writer.remote_sha(maintenance.BRANCH_REF)

    def test_single_draft_idempotent_update_and_no_main_write(self):
        base=writer.remote_sha("refs/heads/main")
        self.publish()
        first=self.tip()
        self.assertEqual(writer.git("diff","--name-only",base,first),maintenance.REPORT)
        self.publish()
        self.assertEqual(self.tip(),first)
        self.report.write_text(REPORT+"\n## Suffix proposals\n\nNone.\n")
        self.env["GITHUB_RUN_ID"]="43"
        self.publish()
        self.assertNotEqual(self.tip(),first)
        self.assertEqual(writer.git("diff","--name-only",base,self.tip()),maintenance.REPORT)
        self.assertEqual(writer.remote_sha("refs/heads/main"),base)
        self.assertEqual(self.requests.count(("pr","create")),1)
        self.assertEqual(self.requests.count(("api","--method","PATCH")),1)

    def test_manual_body_and_human_commit_protected(self):
        self.publish()
        first=self.tip()
        old=self.pr["body"]
        self.pr["body"]+="\nHuman note"
        with self.assertRaisesRegex(RuntimeError,"manual edits"):
            self.publish()
        self.assertEqual(self.tip(),first)
        self.pr["body"]=old
        writer.git("switch","-c","human",first)
        Path("human.txt").write_text("human")
        writer.git("add","human.txt")
        writer.git("commit","-m","human edit")
        writer.git("push","origin","HEAD:"+maintenance.BRANCH_REF)
        human=self.tip()
        with self.assertRaisesRegex(RuntimeError,"human commit"):
            self.publish()
        self.assertEqual(self.tip(),human)

    def test_rehearsal_artifact_cannot_be_published(self):
        self.report.write_text(REPORT+"\nREAD-ONLY REHEARSAL — synthetic State; not scheduled evidence.\n")
        with self.assertRaisesRegex(ValueError,"rehearsal artifact"):
            self.publish()
        self.assertIsNone(self.tip())
        self.assertEqual(self.requests,[])

    def test_untrusted_context_or_stale_main_does_not_write(self):
        for event,ref in (("pull_request","refs/heads/main"),("workflow_dispatch","refs/heads/main"),
                          ("schedule","refs/heads/other")):
            with patch.dict(self.env,GITHUB_EVENT_NAME=event,GITHUB_REF=ref):
                with self.assertRaisesRegex(RuntimeError,"main schedule"):
                    self.publish()
        self.assertIsNone(self.tip())
        self.commit_main("advanced")
        with self.assertRaisesRegex(RuntimeError,"main advanced"):
            self.publish()
        self.assertIsNone(self.tip())
        self.assertEqual(self.requests,[])


class DossierPolicyTest(unittest.TestCase):
    def test_suffix_only_actual_approved_full_and_shared_risk(self):
        hosts=["h"+str(i)+".vendor.net" for i in range(6)]
        cats={"RU":{"domain":hosts,"domain_suffix":[]}}
        approval={"domain":set(hosts[:4]),"domain_suffix":set()}
        promotion={"suffix_proposals":[{"rule":"domain:vendor.net","full_hosts":hosts}]}
        kwargs=dict(root_for=lambda h:"vendor.net",shared_zone=lambda h:True)
        self.assertEqual(maintenance.suffix_dossier(cats,approval,{},set(),promotion,**kwargs),[])
        approval["domain"].add(hosts[4])
        rows=maintenance.suffix_dossier(cats,approval,{},set(),promotion,**kwargs)
        self.assertEqual(rows[0]["full_hosts"],hosts[:5])
        self.assertEqual(rows[0]["decision"],"hold_shared_zone")
    def test_descendant_negative_requires_all_pairs(self):
        host="vendor.net"
        rows=[dict(host=label+"."+host,resolver=server,status="nxdomain_soa")
              for label in maintenance.CHILD_LABELS for server in maintenance.DNS_RESOLVERS]
        self.assertTrue(maintenance.absent_children(host,rows))
        self.assertFalse(maintenance.absent_children(host,rows[:-1]))
        rows[0]["status"]="dns_exists"
        self.assertFalse(maintenance.absent_children(host,rows))
    def test_manual_flag_without_cycles_never_candidate(self):
        state={"domains":{"vendor.net":{"manual_removal_review":True,"last_status":"PARKED"}}}
        cats={"RU":{"domain_suffix":["vendor.net"]}}
        approved={"domain":set(),"domain_suffix":{"vendor.net"}}
        rows,holds=maintenance.parking_dossier(state,cats,approved,{},set(),{"vendor.net"},"2026-12-10",
            root_for=lambda h:h,scope_checker=lambda h:self.fail("scope"),child_checker=lambda h:self.fail("dns"))
        self.assertEqual(rows,[])
        self.assertEqual(holds[0]["reason"],"need_current_verified_parking_receipt")
    def test_covered_official_descendants_still_block_parking(self):
        names=maintenance.known_names({"domains":{}},{"RU":{"domain_suffix":["vendor.net"]}},
            {"domain":set(),"domain_suffix":set()},{},{"candidates":[],"observed_hosts":["api.vendor.net"]})
        self.assertEqual(maintenance.children_of("vendor.net",names),["api.vendor.net"])
    def test_no_verified_hold_receipt(self):
        self.assertEqual(maintenance.hold_dossier({"domains":{}},{"vendor.net":"hold"},"2026-12-10")[0],[])

    def test_native_psl_pair_preserves_icann_and_private_semantics(self):
        rows={
            "tenant.github.io":{"root":"github.io","shared_zone":False},
            "child.example.co.uk":{"root":"example.co.uk","shared_zone":False},
            "example.co.uk":{"root":"example.co.uk","shared_zone":False},
            "sub.com.ru":{"root":"com.ru","shared_zone":False},
        }
        hosts=sorted(rows)
        with patch.object(maintenance,"registration_psl",side_effect=[rows,{
                "github.io":{"root":None,"shared_zone":True},
                "com.ru":{"root":None,"shared_zone":True}}]) as lookup:
            root_for,shared_zone=maintenance.psl_resolvers(hosts)
        lookup.assert_any_call(hosts)
        lookup.assert_any_call(["com.ru","github.io"])
        self.assertEqual(lookup.call_count,2)
        self.assertEqual(root_for("tenant.github.io"),"github.io")
        self.assertTrue(shared_zone("github.io"))
        self.assertTrue(shared_zone("com.ru"))
        self.assertFalse(shared_zone("example.co.uk"))

if __name__=="__main__":
    unittest.main()
