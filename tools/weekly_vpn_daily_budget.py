"""Exact current-run VPN plan binding; legacy daily ledger is read-only."""
from datetime import datetime, timedelta, timezone
import json
import re

LEGACY_KEY = "vpn_daily_budget"
KEY = "vpn_plan_binding"
SHA = re.compile(r"[0-9a-f]{40}")


def match(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _native(mode, **request):
    from discovery_cursor_artifact import native
    return json.loads(native("vpn-effective-plan", "state-binding-" + mode,
                             raw=json.dumps(request, allow_nan=False).encode()))


def validate(state):
    # Ordinary State without either binding needs no additional process.
    if KEY in state or LEGACY_KEY in state:
        _native("validate", state={k: state[k] for k in (KEY, LEGACY_KEY) if k in state})


def plan_row(plan, digest):
    return _native("plan", plan=plan, digest=digest)


def reserve(state, plan, digest, *, today):
    return _native("reserve", state={k: state[k] for k in (KEY, LEGACY_KEY) if k in state},
                   plan=plan, digest=digest, today=today)


def verify_report(state, report, omitted):
    _native("verify", state={k: state[k] for k in (KEY, LEGACY_KEY) if k in state},
            report={k: report[k] for k in ("cycle_key", "source_run", "source_attempt",
                "source_sha", "plan_sha256", "state_tip", "targets", "batch_count") if k in report},
            rows=[{"cohort": r.get("cohort")} for r in report["rows"]], missing=omitted)


def check_window(cycle, *, now=None):
    # Leave enough time for the bounded measurement before midnight UTC.
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("VPN start time must be timezone-aware")
    now = now.astimezone(timezone.utc)
    if now.date().isoformat() != cycle or (now + timedelta(minutes=10)).date() != now.date():
        raise ValueError("VPN measurement outside planned UTC window")
