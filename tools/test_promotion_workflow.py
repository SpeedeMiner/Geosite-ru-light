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
    def condition(self, expression, event, *, full=False, publish_only=False,
                  ref="refs/heads/main", same_repo=True, labels=(), cancelled=False,
                  results=None, targets="true"):
        results = results or {}
        values = {
            "github.event_name": event,
            "inputs.full_weekly_run": full,
            "inputs.promotion_publish_only": publish_only,
            "github.ref": ref,
            "github.head_ref": "fix/isolate-manual-auto-promotion",
            "github.event.pull_request.head.repo.full_name": "owner/repo" if same_repo else "fork/repo",
            "github.repository": "owner/repo",
            "github.event.pull_request.labels.*.name": labels,
            "steps.semantic_gate.outcome": "success",
            "needs.build.outputs.vpn_batches": "[1]",
            "needs.weekly-vpn-plan.outputs.has_targets": targets,
        }
        for job in ("build", "publish", "post-publish", "corporate-audit", "weekly-vpn-kit", *VPN_JOBS):
            values[f"needs.{job}.result"] = results.get(job, "success")
        expression = expression.removeprefix("${{ ").removesuffix(" }}")
        expression = re.sub(r"[a-zA-Z][\w.*-]*(?:\.[\w.*-]+)+",
                            lambda match: repr(values[match[0]]), expression)
        expression = expression.replace("&&", " and ").replace("||", " or ")
        expression = re.sub(r"!(?!=)", " not ", expression)
        functions = {
            "cancelled": lambda: cancelled,
            "always": lambda: True,
            "startsWith": lambda value, prefix: value.startswith(prefix),
            "contains": lambda values, value: value in values,
        }
        return eval(expression.strip(), {"__builtins__": {}}, functions)

    def test_vpn_entrypoints(self):
        conditions = [re.search(r"id: vpn_plan\n        if: (.+)", WORKFLOW)[1]]
        conditions.extend(job_condition(job) for job in VPN_JOBS)
        for expression in conditions:
            for event, expected, options in (
                ("schedule", True, {}),
                ("workflow_dispatch", True, {"full": True}),
                ("workflow_dispatch", False, {}),
                ("workflow_dispatch", False, {"publish_only": True}),
                ("workflow_dispatch", False, {"publish_only": True, "full": True}),
                ("workflow_dispatch", False, {"full": True, "ref": "refs/heads/topic"}),
                ("pull_request", False, {}),
                ("pull_request", False, {"labels": ("vpn-live-test",), "same_repo": False}),
                ("pull_request", expression != conditions[-1], {"labels": ("vpn-live-test",)}),
                ("push", False, {}),
            ):
                with self.subTest(expression=expression, event=event, options=options):
                    self.assertEqual(self.condition(expression, event, **options), expected)

    def test_full_cycles_require_all_vpn_jobs_to_succeed(self):
        expression = job_condition("auto-promotion")
        for event in ("schedule", "workflow_dispatch"):
            self.assertTrue(self.condition(expression, event, full=True))
            for job in VPN_JOBS:
                for result in ("skipped", "failure", "cancelled"):
                    with self.subTest(event=event, job=job, result=result):
                        self.assertFalse(self.condition(expression, event, full=True,
                                                        results={job: result}, targets="false"))

    def test_manual_promotion_requires_vpn_skip_and_healthy_build_and_delivery(self):
        expression = job_condition("auto-promotion")
        skipped = dict.fromkeys(VPN_JOBS, "skipped")
        for publish in ("success", "skipped"):
            results = dict(skipped, publish=publish, **{"post-publish": publish})
            self.assertTrue(self.condition(expression, "workflow_dispatch", results=results))
            for job in ("build", "publish", "post-publish", *VPN_JOBS):
                for result in ("failure", "cancelled"):
                    self.assertFalse(self.condition(expression, "workflow_dispatch",
                                                    results={**results, job: result}))
        self.assertFalse(self.condition(expression, "workflow_dispatch", results=dict(skipped, build="skipped")))
        self.assertFalse(self.condition(expression, "workflow_dispatch", results=dict(skipped, publish="skipped")))
        self.assertFalse(self.condition(expression, "workflow_dispatch", results=skipped, cancelled=True))
        self.assertFalse(self.condition(expression, "workflow_dispatch", results=skipped, publish_only=True))
        self.assertFalse(self.condition(expression, "workflow_dispatch", results=skipped, ref="refs/heads/topic"))
        self.assertFalse(self.condition(expression, "workflow_dispatch"))
        for event in ("pull_request", "push"):
            self.assertFalse(self.condition(expression, event, results=skipped, labels=("vpn-live-test",)))
