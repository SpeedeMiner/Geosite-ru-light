"""Durable conservative daily VPN reservations; no measurement authority.

One nonempty reservation charges the whole effective plan before any shard
may run. Failures, cancellations, omitted shards and unused attempts do not
refund it. The State branch's Git history retains earlier days.
"""
from datetime import date, datetime, timedelta, timezone
import re

from weekly_vpn_plan import BATCH_SIZE, DAILY_PLAN_CAP, DAILY_CANDIDATE_CAP, valid_host, compacted
from weekly_vpn_budget import SKIP_CAP

KEY = "vpn_daily_budget"
BATCH_CAP = DAILY_PLAN_CAP // BATCH_SIZE
SHARD_ATTEMPTS = 6
SHA = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")
NUMBER = re.compile(r"[1-9][0-9]*")


def day_key(value):
    if not isinstance(value, str) or date.fromisoformat(value).isoformat() != value:
        raise ValueError("invalid VPN budget UTC day")
    return value


def match(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def validate(state):
    if KEY not in state:
        return
    ledger = state[KEY]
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
                or not 1 <= row["hosts"] <= DAILY_PLAN_CAP
                or not 0 <= row["candidates"] <= min(row["hosts"], DAILY_CANDIDATE_CAP)
                or row["batches"] != (row["hosts"] + BATCH_SIZE - 1) // BATCH_SIZE
                or (row["run"], row["attempt"]) in ids):
            raise ValueError("invalid daily VPN reservation")
        ids.add((row["run"], row["attempt"]))
    used = totals(ledger)
    if (used["hosts"] > DAILY_PLAN_CAP or used["candidates"] > DAILY_CANDIDATE_CAP
            or used["batches"] > BATCH_CAP
            or (ledger["bootstrap_blocked"] and ledger["reservations"])):
        raise ValueError("daily VPN reservations exceed budget")


def totals(ledger):
    used = {k: sum(r[k] for r in ledger["reservations"]) for k in ("hosts", "candidates", "batches")}
    # Charged and ASN-skip iterations are disjoint logical transport buckets.
    # These are upper-bound reservations, NOT observed OpenVPN connections.
    return dict(used, charged_attempts=used["batches"] * SHARD_ATTEMPTS,
                asn_skips=used["batches"] * SKIP_CAP)


def current(state, cycle):
    day_key(cycle)
    validate(state)
    if KEY not in state:
        # Before rollout, failed/cancelled old runs may have used this day.
        # Never infer free capacity from an absent ledger or credited hosts.
        return dict(cycle_key=cycle, bootstrap_blocked=True, reservations=[])
    ledger = state[KEY]
    if ledger["cycle_key"] > cycle:
        raise ValueError("stale VPN budget cycle")
    if ledger["cycle_key"] < cycle:
        return dict(cycle_key=cycle, bootstrap_blocked=False, reservations=[])
    return dict(ledger, reservations=list(ledger["reservations"]))


def remaining(state, cycle):
    ledger = current(state, cycle)
    if ledger["bootstrap_blocked"]:
        return 0, 0
    used = totals(ledger)
    return (min(DAILY_PLAN_CAP - used["hosts"], (BATCH_CAP - used["batches"]) * BATCH_SIZE),
            DAILY_CANDIDATE_CAP - used["candidates"])


def plan_row(plan, digest):
    rows = plan["targets"]
    if not isinstance(rows, list) or len(rows) > DAILY_PLAN_CAP:
        raise ValueError("invalid reservation targets")
    if any(not isinstance(r, dict) or not valid_host(r["host"]) or compacted(r["host"])
           for r in rows) or len({r["host"] for r in rows}) != len(rows):
        raise ValueError("invalid reservation target membership")
    batches = (len(rows) + BATCH_SIZE - 1) // BATCH_SIZE
    if type(plan["batch_count"]) is not int or plan["batch_count"] != batches:
        raise ValueError("invalid reservation partition")
    return dict(run=plan["source_run"], attempt=plan["source_attempt"], base=plan["source_sha"],
                plan_sha256=digest, prior_tip=plan["state_tip"], hosts=len(rows),
                candidates=sum(r["cohort"] != "weekly_unknown" for r in rows), batches=batches)


def reserve(state, plan, digest, *, today):
    cycle = day_key(plan["cycle_key"])
    if cycle != day_key(today):
        raise ValueError("reservation outside current UTC day")
    ledger = current(state, cycle)
    row = plan_row(plan, digest)
    if any((r["run"], r["attempt"]) == (row["run"], row["attempt"]) for r in ledger["reservations"]):
        raise ValueError("VPN attempt already reserved; never replay its measurement")
    hosts, candidates = remaining(state, cycle)
    if row["hosts"] > hosts or row["candidates"] > candidates:
        raise ValueError("effective plan exceeds remaining daily VPN budget")
    if row["hosts"]:
        ledger["reservations"].append(row)
    validate({KEY: ledger})
    return ledger


def verify_report(state, report, omitted):
    validate(state)
    ledger = state.get(KEY)
    if not ledger or ledger["cycle_key"] != report["cycle_key"] or ledger["bootstrap_blocked"]:
        raise ValueError("missing current VPN reservation ledger")
    expected = dict(run=report["source_run"], attempt=report["source_attempt"],
                    base=report["source_sha"], plan_sha256=report["plan_sha256"],
                    prior_tip=report["state_tip"], hosts=report["targets"],
                    candidates=sum(r["cohort"] != "weekly_unknown" for r in report["rows"] + omitted),
                    batches=report["batch_count"])
    if expected not in ledger["reservations"]:
        raise ValueError("VPN evidence does not match durable reservation")


def check_window(cycle, *, now=None):
    # The bounded privileged measurement command has an 8-minute timeout
    # plus a 6-second kill grace. Leave margin for namespace/runner overhead;
    # no new reservation from an old UTC day may start a tunnel tomorrow.
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("VPN start time must be timezone-aware")
    now = now.astimezone(timezone.utc)
    if now.date().isoformat() != day_key(cycle) or (now + timedelta(minutes=10)).date() != now.date():
        raise ValueError("VPN measurement outside reserved UTC window")
