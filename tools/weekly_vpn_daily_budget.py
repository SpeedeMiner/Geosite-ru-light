"""Exact current-run VPN plan binding; legacy daily ledger is read-only.

The pre-measurement State write preserves research and binds the plan to its
parent State. No historical spend, attempt count or daily quota is consulted.
"""
from datetime import date, datetime, timedelta, timezone
import re

from weekly_vpn_plan import BATCH_SIZE, RUN_TARGET_CAP, valid_host, compacted
from weekly_vpn_budget import SKIP_CAP

LEGACY_KEY = "vpn_daily_budget"
KEY = "vpn_plan_binding"
LEGACY_HOST_CAP = 80
LEGACY_CANDIDATE_CAP = 40
BATCH_CAP = LEGACY_HOST_CAP // BATCH_SIZE
SHARD_ATTEMPTS = 6
SHA = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")
NUMBER = re.compile(r"[1-9][0-9]*")


def day_key(value):
    if not isinstance(value, str) or date.fromisoformat(value).isoformat() != value:
        raise ValueError("invalid VPN UTC day")
    return value


def match(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def validate_legacy(state):
    if LEGACY_KEY not in state:
        return
    ledger = state[LEGACY_KEY]
    if (not isinstance(ledger, dict) or set(ledger) != {"cycle_key", "bootstrap_blocked", "reservations"}
            or type(ledger["bootstrap_blocked"]) is not bool
            or not isinstance(ledger["reservations"], list)
            or len(ledger["reservations"]) > BATCH_CAP):
        raise ValueError("invalid daily VPN budget ledger")
    day_key(ledger["cycle_key"])
    ids = set()
    for row in ledger["reservations"]:
        if (not isinstance(row, dict) or set(row) != {"run", "attempt", "base", "plan_sha256",
                "prior_tip", "hosts", "candidates", "batches"}
                or not match(NUMBER, row["run"]) or not match(NUMBER, row["attempt"])
                or not match(SHA, row["base"]) or not match(DIGEST, row["plan_sha256"])
                or (row["prior_tip"] is not None and not match(SHA, row["prior_tip"]))
                or any(type(row[k]) is not int for k in ("hosts", "candidates", "batches"))
                or not 1 <= row["hosts"] <= LEGACY_HOST_CAP
                or not 0 <= row["candidates"] <= min(row["hosts"], LEGACY_CANDIDATE_CAP)
                or row["batches"] != (row["hosts"] + BATCH_SIZE - 1) // BATCH_SIZE
                or (row["run"], row["attempt"]) in ids):
            raise ValueError("invalid daily VPN reservation")
        ids.add((row["run"], row["attempt"]))
    used = totals(ledger)
    if (used["hosts"] > LEGACY_HOST_CAP or used["candidates"] > LEGACY_CANDIDATE_CAP
            or used["batches"] > BATCH_CAP
            or (ledger["bootstrap_blocked"] and ledger["reservations"])):
        raise ValueError("daily VPN reservations exceed budget")


def totals(ledger):
    used = {k: sum(r[k] for r in ledger["reservations"]) for k in ("hosts", "candidates", "batches")}
    # Charged and ASN-skip iterations are disjoint logical transport buckets.
    # These are upper-bound reservations, NOT observed OpenVPN connections.
    return dict(used, charged_attempts=used["batches"] * SHARD_ATTEMPTS,
                asn_skips=used["batches"] * SKIP_CAP)


def validate(state):
    validate_legacy(state)
    if KEY not in state:
        return
    row = state[KEY]
    if (not isinstance(row, dict) or set(row) != {"cycle_key", "run", "attempt", "base",
            "plan_sha256", "prior_tip", "hosts", "candidates", "batches"}
            or not match(NUMBER, row["run"]) or not match(NUMBER, row["attempt"])
            or not match(SHA, row["base"]) or not match(DIGEST, row["plan_sha256"])
            or (row["prior_tip"] is not None and not match(SHA, row["prior_tip"]))
            or any(type(row[k]) is not int for k in ("hosts", "candidates", "batches"))
            or not 0 <= row["hosts"] <= RUN_TARGET_CAP
            or not 0 <= row["candidates"] <= row["hosts"]
            or row["batches"] != (row["hosts"] + BATCH_SIZE - 1) // BATCH_SIZE):
        raise ValueError("invalid current VPN plan binding")
    day_key(row["cycle_key"])


def plan_row(plan, digest):
    rows = plan["targets"]
    if not isinstance(rows, list) or len(rows) > RUN_TARGET_CAP:
        raise ValueError("invalid per-run VPN targets")
    if any(not isinstance(r, dict) or not valid_host(r["host"]) or compacted(r["host"])
           for r in rows) or len({r["host"] for r in rows}) != len(rows):
        raise ValueError("invalid VPN target membership")
    batches = (len(rows) + BATCH_SIZE - 1) // BATCH_SIZE
    if type(plan["batch_count"]) is not int or plan["batch_count"] != batches:
        raise ValueError("invalid VPN partition")
    return dict(cycle_key=day_key(plan["cycle_key"]), run=plan["source_run"],
                attempt=plan["source_attempt"], base=plan["source_sha"],
                plan_sha256=digest, prior_tip=plan["state_tip"], hosts=len(rows),
                candidates=sum(r["cohort"] != "weekly_unknown" for r in rows), batches=batches)


def reserve(state, plan, digest, *, today):
    cycle = day_key(plan["cycle_key"])
    if cycle != day_key(today):
        raise ValueError("plan binding outside current UTC day")
    validate(state)
    prior = state.get(KEY)
    row = plan_row(plan, digest)
    if prior and prior["cycle_key"] > cycle:
        raise ValueError("stale VPN plan cycle")
    if prior and (prior["run"], prior["attempt"]) == (row["run"], row["attempt"]):
        raise ValueError("VPN attempt already bound; never replay its measurement")
    validate({KEY: row})
    return row


def verify_report(state, report, omitted):
    validate(state)
    expected = dict(cycle_key=report["cycle_key"], run=report["source_run"],
                    attempt=report["source_attempt"], base=report["source_sha"],
                    plan_sha256=report["plan_sha256"], prior_tip=report["state_tip"],
                    hosts=report["targets"],
                    candidates=sum(r["cohort"] != "weekly_unknown" for r in report["rows"] + omitted),
                    batches=report["batch_count"])
    if expected != state.get(KEY):
        raise ValueError("VPN evidence does not match durable plan binding")


def check_window(cycle, *, now=None):
    # The bounded privileged measurement command has an 8-minute timeout
    # plus a 6-second kill grace. Leave margin for namespace/runner overhead;
    # no plan from an old UTC day may start a tunnel tomorrow.
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("VPN start time must be timezone-aware")
    now = now.astimezone(timezone.utc)
    if now.date().isoformat() != day_key(cycle) or (now + timedelta(minutes=10)).date() != now.date():
        raise ValueError("VPN measurement outside planned UTC window")
