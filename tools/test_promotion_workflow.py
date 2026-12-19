import re
import unittest
from pathlib import Path


WORKFLOW = (Path(__file__).resolve().parents[1] / ".github/workflows/blank.yml").read_text(
    encoding="utf-8"
)
VPN_JOBS = ("weekly-vpn-plan", "weekly-vpn-measure", "weekly-vpn-collect", "weekly-vpn-quarantine")


def job_condition(job):
    body = re.search(rf"^  {job}:\n(.*?)(?=^  [\w-]+:|\Z)", WORKFLOW, re.M | re.S)[1]
    return re.search(r"^    if: (.+)$", body, re.M)[1]


class PromotionWorkflowTest(unittest.TestCase):
    def test_toolkit_verification_uses_producer_attempt(self):
        headers = list(re.finditer(r"^  ([\w-]+):[ \t]*$", WORKFLOW, re.M))
        jobs = {
            match[1]: WORKFLOW[match.end():headers[i + 1].start() if i + 1 < len(headers) else len(WORKFLOW)]
            for i, match in enumerate(headers)
        }
        self.assertRegex(jobs["weekly-vpn-kit"], r"(?m)^      toolkit_run_attempt: \$\{\{ github\.run_attempt \}\}$")
        expected = {"weekly-vpn-measure": 2, "weekly-vpn-quarantine": 1,
                    "auto-promotion": 1, "maintenance-rehearsal": 1, "maintenance-dossier": 1}
        found = {}
        for job, body in jobs.items():
            for step in re.split(r"^      - ", body, flags=re.M)[1:]:
                if not re.search(r"vpn-toolkit verify(?:-runtime)? ", step):
                    continue
                if job == "weekly-vpn-kit":
                    self.assertNotIn("VPN_KIT_RUN_ATTEMPT:", step)
                    continue
                with self.subTest(job=job, step=step.splitlines()[0]):
                    self.assertRegex(step, r"(?m)^          VPN_KIT_RUN_ATTEMPT: \$\{\{ needs\.weekly-vpn-kit\.outputs\.toolkit_run_attempt \}\}$")
                    found[job] = found.get(job, 0) + 1
        self.assertEqual(found, expected)

    def test_download_artifact_names_are_bound_to_producers(self):
        # A failed-job rerun can reuse a producer from an earlier attempt.
        headers = list(re.finditer(r"^  ([\w-]+):[ \t]*$", WORKFLOW, re.M))
        jobs = {
            match[1]: WORKFLOW[match.end():headers[i + 1].start() if i + 1 < len(headers) else len(WORKFLOW)]
            for i, match in enumerate(headers)
        }
        bindings = {
            "build": ("maintenance_rolling_artifact_name", "geosite-maintenance-rolling"),
            "weekly-vpn-kit": ("toolkit_artifact_name", "weekly-vpn-toolkit"),
            "official-endpoints": ("official_endpoints_artifact_name", "geosite-official-endpoints"),
            "maintenance-dossier": ("dossier_artifact_name", "geosite-maintenance-dossier"),
        }
        downloads = set()
        for job, body in jobs.items():
            for step in re.split(r"^      - ", body, flags=re.M)[1:]:
                if not re.search(r"^ *(?:uses: )?actions/download-artifact@", step, re.M):
                    if not step.startswith("uses: actions/download-artifact@"):
                        continue
                with self.subTest(job=job, step=step.splitlines()[0]):
                    name = re.search(r"^          name: (.+)$", step, re.M)
                    if not name:
                        continue
                    self.assertNotIn("github.run_attempt", name[1])
                    for producer, (output, prefix) in bindings.items():
                        if name[1] != "${{ needs." + producer + ".outputs." + output + " }}":
                            continue
                        needs = re.search(r"^    needs: (.+)$", body, re.M)
                        self.assertIsNotNone(needs)
                        self.assertIn(producer, re.findall(r"[\w-]+", needs[1]))
                        self.assertRegex(jobs[producer], r"(?m)^      " + output + r": " +
                                         prefix + r"-\$\{\{ github\.run_attempt \}\}$")
                        self.assertIn("          name: " + prefix + "-${{ github.run_attempt }}", jobs[producer])
                        downloads.add((job, producer))
        expected = {
            ("official-endpoints", "build"), ("maintenance-rehearsal", "build"),
            ("weekly-vpn-plan", "official-endpoints"), ("maintenance-rehearsal", "official-endpoints"),
            ("maintenance-dossier", "official-endpoints"), ("maintenance-draft", "maintenance-dossier"),
            *((job, "weekly-vpn-kit") for job in (
                "weekly-vpn-measure", "weekly-vpn-quarantine", "auto-promotion",
                "maintenance-rehearsal", "maintenance-dossier")),
        }
        self.assertEqual(downloads, expected)

    def condition(self, expression, event, *, full=False,
                  ref="refs/heads/main", same_repo=True, labels=(), cancelled=False,
                  results=None, targets="true", head_ref="fix/isolate-manual-auto-promotion",
                  semantic_outcome="success", vpn_batches="[1]", mode_output=None,
                  publish_allowed="true", release_identical="false", partial_verified="false"):
        results = results or {}
        values = {
            "github.event_name": event,
            "inputs.full_weekly_run": full,
            "github.ref": ref,
            "github.head_ref": head_ref,
            "github.event.pull_request.head.repo.full_name": "owner/repo" if same_repo else "fork/repo",
            "github.repository": "owner/repo",
            "github.event.pull_request.labels.*.name": labels,
            "steps.semantic_gate.outcome": semantic_outcome,
            "needs.build.outputs.vpn_batches": vpn_batches,
            "needs.build.outputs.publish_allowed": publish_allowed,
            "needs.build.outputs.release_identical": release_identical,
            "needs.weekly-vpn-plan.outputs.has_targets": targets,
            "needs.weekly-vpn-collect.outputs.partial_verified": partial_verified,
        }
        for job in ("build", "publish", "post-publish", "publication-check", "corporate-audit", "weekly-vpn-kit", *VPN_JOBS):
            values[f"needs.{job}.result"] = results.get(job, "success")

        values["needs.weekly-vpn-reserve.result"] = results.get("weekly-vpn-reserve",
            "success" if event=="schedule" or (event=="workflow_dispatch" and full) else "skipped")

        functions = {
            "cancelled": lambda: cancelled,
            "always": lambda: True,
            "startsWith": lambda value, prefix: value.startswith(prefix),
            "contains": lambda values, value: value in values,
        }
        def evaluate(expr):
            expr = expr.removeprefix("${{ ").removesuffix(" }}")
            expr = re.sub(r"[a-zA-Z][\w.*-]*(?:\.[\w.*-]+)+",
                          lambda match: repr(values[match[0]]), expr)
            expr = expr.replace("&&", " and ").replace("||", " or ")
            expr = re.sub(r"!(?!=)", " not ", expr)
            return eval(expr.strip(), {"__builtins__": {}}, functions)

        # Model the actual step's eligibility expression and its string output.
        # This evaluator tests the workflow's explicit predicates, not GitHub's
        # complete expression engine or implicit job-status semantics.
        mode = re.search(r"^          VPN_RESEARCH_ENABLED: (.+)$", WORKFLOW, re.M)[1]
        mode_if = re.search(r"id: vpn_mode\n        if: (.+)", WORKFLOW)[1]
        enabled = str(bool(evaluate(mode))).lower() if evaluate(mode_if) else ""
        if mode_output is not None:
            enabled = mode_output
        values["steps.vpn_mode.outputs.enabled"] = enabled
        values["needs.build.outputs.vpn_research_enabled"] = enabled
        return evaluate(expression)

    def test_vpn_entrypoints(self):
        conditions = [re.search(r"id: vpn_plan\n        if: (.+)", WORKFLOW)[1]]
        conditions.extend(job_condition(job) for job in VPN_JOBS)
        for expression in conditions:
            for event, expected, options in (
                ("schedule", True, {}),
                ("workflow_dispatch", True, {"full": True}),
                ("workflow_dispatch", False, {}),
                ("workflow_dispatch", False, {"full": True, "ref": "refs/heads/topic"}),
                ("pull_request", False, {}),
                ("pull_request", False, {"labels": ("vpn-live-test",), "same_repo": False}),
                ("pull_request", expression != conditions[-1], {"labels": ("vpn-live-test",)}),
                ("push", False, {}),
            ):
                with self.subTest(expression=expression, event=event, options=options):
                    self.assertEqual(self.condition(expression, event, **options), expected)

    def test_all_research_branches_share_entrypoint_without_pr_writes(self):
        base = re.search(r"id: vpn_plan\n        if: (.+)", WORKFLOW)[1]
        readers = [base] + [job_condition(job) for job in VPN_JOBS[:-1]]
        branches = (
            "feat/vpn-classifier-calibration-canary", "feat/utls-russian-trusted-ca",
            "feat/daily-full-pipeline", "fix/vpn-asn-selection-budget",
            "fix/daily-approved-publication", "feat/p1-3-resilient-vpn-and-scheduler", "automation/weekly-vpn-fixture",
        )
        for branch in branches + ("ordinary-feature",):
            for same_repo in (True, False):
                for labels in ((), ("vpn-live-test",)):
                    expected = same_repo and (branch.startswith("automation/weekly-vpn-") or bool(labels))
                    opts = dict(head_ref=branch, same_repo=same_repo, labels=labels)
                    with self.subTest(**opts):
                        for expression in readers:
                            self.assertEqual(self.condition(expression, "pull_request", **opts), expected)
                        for job in ("weekly-vpn-reserve", "weekly-vpn-quarantine", "auto-promotion"):
                            self.assertFalse(self.condition(job_condition(job), "pull_request", **opts))

    def test_research_fails_closed_and_collects_failed_measurements(self):
        base = re.search(r"id: vpn_plan\n        if: (.+)", WORKFLOW)[1]
        readers = [base] + [job_condition(job) for job in VPN_JOBS[:-1]]
        for expression in readers:
            self.assertFalse(self.condition(expression, "schedule", cancelled=True))
            self.assertFalse(self.condition(expression, "schedule", semantic_outcome="failure"))
            self.assertFalse(self.condition(expression, "schedule", mode_output=""))
            self.assertFalse(self.condition(expression, "schedule", mode_output="false"))
        self.assertFalse(self.condition(job_condition("weekly-vpn-plan"), "schedule", vpn_batches=""))
        for result in ("failure", "cancelled"):
            self.assertFalse(self.condition(job_condition("weekly-vpn-plan"), "schedule",
                                            results={"corporate-audit": result}))
        for job in ("weekly-vpn-measure", "weekly-vpn-collect"):
            self.assertFalse(self.condition(job_condition(job), "schedule", targets="false"))
        self.assertTrue(self.condition(job_condition("weekly-vpn-collect"), "schedule",
                                       results={"weekly-vpn-measure": "failure"}))
        self.assertFalse(self.condition(job_condition("weekly-vpn-quarantine"), "schedule",
                                        results={"weekly-vpn-measure": "failure"}))

    def test_empty_plan_skips_reservation_and_allows_promotion(self):
        skipped=dict.fromkeys(("weekly-vpn-reserve","weekly-vpn-measure",
                               "weekly-vpn-collect","weekly-vpn-quarantine"),"skipped")
        opts=dict(targets="false",results=skipped)
        for event,full in (("schedule",False),("workflow_dispatch",True)):
            self.assertFalse(self.condition(job_condition("weekly-vpn-reserve"),event,full=full,**opts))
            self.assertFalse(self.condition(job_condition("weekly-vpn-quarantine"),event,full=full,**opts))
            self.assertTrue(self.condition(job_condition("auto-promotion"),event,full=full,**opts))
            for job in skipped:
                for result in ("success","failure","cancelled"):
                    self.assertFalse(self.condition(job_condition("auto-promotion"),event,full=full,
                        targets="false",results={**skipped,job:result}))
            self.assertFalse(self.condition(job_condition("auto-promotion"),event,full=full,
                targets="false",results={**skipped,"weekly-vpn-kit":"failure"}))
        self.assertFalse(self.condition(job_condition("weekly-vpn-reserve"),"pull_request",**opts))
        self.assertFalse(self.condition(job_condition("weekly-vpn-reserve"),"schedule",cancelled=True,**opts))
        self.assertFalse(self.condition(job_condition("weekly-vpn-reserve"),"schedule",mode_output="false",**opts))
        self.assertFalse(self.condition(job_condition("weekly-vpn-reserve"),"schedule",targets="false",
                                        results={**opts["results"],"weekly-vpn-plan":"failure"}))

    def test_promotion_evidence_ready_matches_empty_and_measured_cycles(self):
        expression=re.search(r"^          PROMOTION_EVIDENCE_READY: (.+)$", WORKFLOW, re.M)[1]
        skipped=dict.fromkeys(("weekly-vpn-reserve","weekly-vpn-measure",
                               "weekly-vpn-collect","weekly-vpn-quarantine"),"skipped")
        self.assertTrue(self.condition(expression,"schedule",targets="false",results=skipped))
        self.assertTrue(self.condition(expression,"workflow_dispatch",results=skipped))
        self.assertTrue(self.condition(expression,"schedule"))
        self.assertFalse(self.condition(expression,"schedule",targets="true",results=skipped))
        for job in skipped:
            self.assertFalse(self.condition(expression,"schedule",targets="false",
                results={**skipped,job:"failure"}))
        self.assertFalse(self.condition(expression,"schedule",targets="false",
            results={**skipped,"weekly-vpn-kit":"failure"}))

    def test_production_measurement_requires_reservation(self):
        for result in ("failure","cancelled","skipped"):
            for job in ("weekly-vpn-measure","weekly-vpn-collect","weekly-vpn-quarantine","auto-promotion"):
                self.assertFalse(self.condition(job_condition(job),"schedule",
                                                results={"weekly-vpn-reserve":result}))
        block=WORKFLOW.split("  weekly-vpn-reserve:\n",1)[1].split("  weekly-vpn-kit:\n",1)[0]
        self.assertIn("contents: write",block)
        self.assertIn("persist-credentials: false",block)
        self.assertEqual(block.count("promotion_transaction_journal.py guard"),2)
        self.assertEqual(block.count("--reserve"),2)
        self.assertIn("VPN_PLAN_SHA256:",block)
        self.assertIn("STATE_RECEIPT_SHA256",block)
        self.assertIn("steps.reserve.outputs.state_tip",block)

    def test_verified_partial_matrix_only(self):
        for job in ("weekly-vpn-quarantine","auto-promotion"):
            expr=job_condition(job)
            self.assertTrue(self.condition(expr,"schedule",results={"weekly-vpn-measure":"failure"},partial_verified="true"))
            for failed in ("weekly-vpn-kit","weekly-vpn-collect"):
                self.assertFalse(self.condition(expr,"schedule",results={"weekly-vpn-measure":"failure",failed:"failure"},partial_verified="true"))
            self.assertFalse(self.condition(expr,"schedule",results={"weekly-vpn-measure":"cancelled"},partial_verified="true"))
            self.assertFalse(self.condition(expr,"pull_request",results={"weekly-vpn-measure":"failure"},partial_verified="true"))

    def test_main_ci_covers_internal_packages(self):
        self.assertNotIn("promotion_publish_only", WORKFLOW)
        for event in ("pull_request", "push"):
            body = re.search(rf"^  {event}:\n(.*?)(?=^  [\w-]+:|^\w+:|\Z)",
                             WORKFLOW, re.M | re.S)[1]
            paths = re.search(r"^    paths:\n((?:      - .+\n|      #.*\n)+)", body, re.M)[1]
            self.assertIn('      - "internal/**"', paths, event)
        self.assertIn('vpn_research_enabled: ${{ steps.vpn_mode.outputs.enabled }}', WORKFLOW)
        self.assertEqual(WORKFLOW.count("VPN_RESEARCH_ENABLED: "), 1)

    def test_full_cycles_require_all_vpn_jobs_to_succeed(self):
        expression = job_condition("auto-promotion")
        for event in ("schedule", "workflow_dispatch"):
            self.assertTrue(self.condition(expression, event, full=True))
            for job in (*VPN_JOBS,"weekly-vpn-reserve"):
                for result in ("skipped", "failure", "cancelled"):
                    with self.subTest(event=event, job=job, result=result):
                        self.assertFalse(self.condition(expression, event, full=True,
                                                        results={job: result}, targets="true"))

    def test_manual_promotion_requires_vpn_skip_and_healthy_build_and_delivery(self):
        expression = job_condition("auto-promotion")
        skipped = dict.fromkeys((*VPN_JOBS,"weekly-vpn-kit","weekly-vpn-reserve"), "skipped")
        for publish in ("success", "skipped"):
            results = dict(skipped, publish=publish, **{"post-publish": publish})
            self.assertTrue(self.condition(expression, "workflow_dispatch", results=results))
            for job in ("build", "publish", "post-publish", "publication-check", *VPN_JOBS,"weekly-vpn-reserve"):
                for result in ("failure", "cancelled"):
                    self.assertFalse(self.condition(expression, "workflow_dispatch",
                                                    results={**results, job: result}))
        self.assertFalse(self.condition(expression, "workflow_dispatch", results=dict(skipped, build="skipped")))
        self.assertFalse(self.condition(expression, "workflow_dispatch", results=dict(skipped, publish="skipped")))
        self.assertFalse(self.condition(expression, "workflow_dispatch", results=skipped, cancelled=True))
        self.assertFalse(self.condition(expression, "workflow_dispatch", results=skipped, ref="refs/heads/topic"))
        self.assertFalse(self.condition(expression, "workflow_dispatch"))
        for event in ("pull_request", "push"):
            self.assertFalse(self.condition(expression, event, results=skipped, labels=("vpn-live-test",)))

    def test_publish_and_delivery_explicit_status_and_outputs(self):
        publish = job_condition("publish")
        delivery = job_condition("post-publish")
        for event in ("push", "schedule", "workflow_dispatch"):
            self.assertTrue(self.condition(publish, event))
            self.assertTrue(self.condition(delivery, event))
            for invalid in ("", "true", "unknown"):
                self.assertFalse(self.condition(publish, event, release_identical=invalid))
            for invalid in ("", "false", "unknown"):
                self.assertFalse(self.condition(publish, event, publish_allowed=invalid))
            for result in ("failure", "cancelled", "skipped"):
                self.assertFalse(self.condition(publish, event, results={"build": result}))
                self.assertFalse(self.condition(delivery, event, results={"publish": result}))
            self.assertFalse(self.condition(publish, event, cancelled=True))
            self.assertFalse(self.condition(delivery, event, cancelled=True))
        self.assertFalse(self.condition(publish, "pull_request"))
        self.assertFalse(self.condition(delivery, "pull_request"))

    def test_official_intake_is_optional_read_only_and_bound(self):
        block=WORKFLOW.split("  weekly-vpn-plan:\n",1)[1].split("  weekly-vpn-reserve:\n",1)[0]
        self.assertIn("needs: [build, corporate-audit, official-endpoints]",block)
        self.assertIn("if: needs.official-endpoints.result == 'success'",block)
        self.assertIn("name: ${{ needs.official-endpoints.outputs.official_endpoints_artifact_name }}",block)
        self.assertIn("OFFICIAL_ROLLING_SHA: ${{ needs.build.outputs.rolling_sha }}",block)
        self.assertIn('args+=(--official official/official-endpoints.json)',block)
        self.assertNotRegex(block,r"(?m)^\s+\w[\w-]*: write$")
        expr=job_condition("official-endpoints")
        self.assertTrue(self.condition(expr,"schedule"))
        self.assertTrue(self.condition(expr,"workflow_dispatch",full=True))
        self.assertFalse(self.condition(expr,"workflow_dispatch",full=True,ref="refs/heads/topic"))
        self.assertFalse(self.condition(expr,"push"))
