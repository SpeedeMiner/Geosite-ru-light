from copy import deepcopy
import hashlib
import io
import json
import zipfile
import unittest

from test_geosite_schedule_watchdog import NOW, run, inventory
from geosite_schedule_watchdog import observe
from geosite_schedule_incidents import proposals, compare


def job(r,id,name,conclusion="success"):
    return dict(id=id,run_id=r["id"],run_attempt=r["run_attempt"],head_sha=r["head_sha"],
                name=name,status="completed",conclusion=conclusion)


def payload(*items):
    return dict(total_count=len(items),jobs=list(items))


def report(r,*items):
    return proposals(observe(inventory(r),NOW),{str(r["id"]):payload(*items)})


class IncidentTests(unittest.TestCase):
    def test_related_failures_are_one_execution_incident(self):
        r=run(47759479739,7,5,conclusion="failure")
        result=report(r,job(r,1,"build"),job(r,2,"weekly-vpn-measure (2)","failure"),
                      job(r,3,"weekly-vpn-collect","failure"),
                      job(r,4,"weekly-vpn-quarantine","skipped"),
                      job(r,5,"auto-promotion","skipped"))
        execution=[x for x in result["incidents"] if x["kind"]=="execution"]
        self.assertEqual(len(execution),1)
        self.assertEqual({j["name"] for j in execution[0]["details"]["failed_jobs"]},
                         {"weekly-vpn-measure (2)","weekly-vpn-collect"})
        self.assertEqual(result["job_observations"][0]["quarantine"],"skipped")

    def test_delivery_success_and_skips_never_verify_delivery(self):
        r=run(48268629337)
        for conclusion in ("skipped","success"):
            result=report(r,job(r,1,"build"),job(r,2,"publish",conclusion),
                          job(r,3,"post-publish",conclusion))
            self.assertEqual(result["job_observations"][0]["delivery"],conclusion)
            self.assertFalse(result["delivery_verified"])
            self.assertFalse(result["job_observations"][0]["delivery_verified"])
            self.assertFalse(any(x["kind"]=="execution" for x in result["incidents"]))

    def test_recovery_only_is_not_a_build_or_verified_delivery(self):
        r=run(10)
        def recovered(r):
            return report(r,job(r,1,"recovery"),job(r,2,"build","skipped"),
                          job(r,3,"publish","skipped"),job(r,4,"post-publish","skipped"))
        row=recovered(r)["job_observations"][0]
        self.assertEqual(row["run_kind"],"recovery_only_observed")
        self.assertEqual(row["recovery"],"success")
        self.assertFalse(row["delivery_verified"])
        self.assertEqual(recovered(run(10,attempt=2))["job_observations"][0]["run_kind"],
                         "build_not_confirmed")
        normal=report(r,job(r,1,"build"),job(r,2,"recovery"),
                      job(r,3,"weekly-vpn-kit"))["job_observations"][0]
        self.assertEqual(normal["run_kind"],"build_completed_observed")
        self.assertEqual(normal["toolkit"],"success")
        absent=report(r,job(r,1,"recovery"))["job_observations"][0]
        self.assertEqual(absent["run_kind"],"build_not_confirmed")

    def test_stable_keys_and_diff_across_attempts(self):
        r=run(10,conclusion="failure")
        old=report(r,job(r,1,"build","failure"))
        same=report(r,job(r,1,"build","failure"))
        self.assertTrue(all(x["change"]=="unchanged" for x in compare(old,same)))
        retry=run(10,attempt=2,conclusion="failure")
        new=report(retry,job(retry,2,"build","failure"))
        changes=compare(old,new)
        # The two earlier empty dates also produce unchanged missing incidents.
        self.assertEqual(sorted(x["change"] for x in changes),["changed","unchanged","unchanged","unchanged"])
        self.assertEqual([x["key"] for x in changes if x["change"]=="changed"],
                         [x["key"] for x in old["incidents"] if x["kind"]=="execution"])
        success=run(10,attempt=3)
        final=report(success,job(success,3,"build"))
        self.assertIn("no_longer_observed_unverified",[x["change"] for x in compare(new,final)])
        self.assertTrue(final["job_observations"][0]["partial_rerun_possible"])
        self.assertTrue(all(not x["resolution_verified"] for x in compare(new,final)))

    def test_reject_incomplete_and_mixed_attempt_evidence(self):
        r=run(1)
        base=observe(inventory(r),NOW)
        j=job(r,2,"build")
        for bad in (dict(total_count=2,jobs=[j]),payload(j,j),
                    payload(dict(j,run_attempt=2)),payload(dict(j,run_id=9)),
                    payload(dict(j,head_sha="b"*40)),payload(dict(j,status="in_progress"))):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                proposals(base,{"1":bad})
        with self.assertRaisesRegex(ValueError,"missing or extra"):
            proposals(base,{})

    def test_prior_snapshot_tampering_is_rejected(self):
        r=run(1)
        old=report(r,job(r,1,"build"))
        altered=deepcopy(old)
        altered["incidents"][0]["fingerprint"]="f"*64
        with self.assertRaisesRegex(ValueError,"invalid previous incident"):
            compare(altered,old)

    def test_actual_historical_job_observations(self):
        import json
        from pathlib import Path
        from geosite_schedule_watchdog import timestamp
        fixture=json.loads((Path(__file__).resolve().parents[1]/
            "tests/fixtures/schedule-incidents-2026-12-09.json").read_text())
        result=proposals(observe(fixture["inventory"],timestamp(fixture["now"])),fixture["jobs"])
        by_id={row["run_id"]:row for row in result["job_observations"]}
        self.assertEqual(len(by_id),3)
        self.assertEqual(by_id[48268629337]["delivery"],"skipped")
        self.assertEqual(by_id[48030688359]["delivery"],"success")
        self.assertFalse(by_id[48030688359]["delivery_verified"])
        self.assertEqual(len(by_id[47759479739]["failed_jobs"]),2)
        self.assertEqual(len(result["incidents"]),4)

    def test_attempt_bound_diagnostics_are_not_authorization(self):
        from geosite_schedule_incidents import decode_diagnostics, read_diagnostic_zip, DIAGNOSTIC_REASONS
        r=run(10,conclusion="failure")
        row=dict(schema=1,mode="locked",source="fixture",revision="a"*40,
                 expected_digest="b"*64,fetch_method="pinned_upstream",failure_reason="http_404")
        records=[dict(row,failure_reason=reason) for reason in sorted(DIAGNOSTIC_REASONS)]
        raw=b"\n".join(json.dumps(item).encode() for item in records)
        self.assertEqual(decode_diagnostics(raw,{"locked"}),records)
        with self.assertRaises(ValueError):
            decode_diagnostics(raw,{"live"})
        with self.assertRaises(ValueError):
            decode_diagnostics(json.dumps(dict(row,secret="fixture")).encode(),{"locked"})
        stream=io.BytesIO()
        with zipfile.ZipFile(stream,"w") as z:
            z.writestr("geosite-input-diagnostics.jsonl",raw)
        zipped=stream.getvalue()
        observed=observe(inventory(r),NOW)
        run_record=next(x for c in observed["cycles"] for x in c["runs"])
        asset=dict(digest="sha256:"+hashlib.sha256(zipped).hexdigest(),size_in_bytes=len(zipped),
                   workflow_run={"id":r["id"],"head_sha":r["head_sha"]})
        self.assertEqual(read_diagnostic_zip(zipped,asset,run_record,"geosite-input-diagnostics.jsonl",{"locked"}),records)
        with self.assertRaises(ValueError):
            read_diagnostic_zip(zipped,dict(asset,digest="sha256:"+"0"*64),run_record,
                                "geosite-input-diagnostics.jsonl",{"locked"})
        result=proposals(observed,{str(r["id"]):dict(payload(job(r,1,"build","failure")),input_diagnostics=records)})
        incident=next(x for x in result["incidents"] if x["kind"]=="execution")
        self.assertEqual(incident["details"]["input_diagnostics"],records)
        self.assertFalse(result["authorization"])
        self.assertFalse(incident["resolution_verified"])
