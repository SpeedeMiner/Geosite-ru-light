"""Deterministic VPN scheduling hints, never evidence or routing authority."""
from datetime import date,timedelta
import json

STABLE_DAYS=(3,7,14,30,60)
TEMP_DAYS=(2,4)
SEEN_CAP=4000


def history_batch(requests, *, go_binary=None):
    from locked_geosite_inputs import native
    output = []
    for i in range(0, len(requests), 512):
        batch = requests[i:i+512]
        result = json.loads(native("vpn-effective-plan", "state-history",
                                   raw=json.dumps(batch, allow_nan=False).encode(), go_binary=go_binary))
        fields = {"first_seen_at", "first_source", "first_seen_quality", "vpn_failure_kind",
                  "vpn_stability", "next_check_after", "vpn_suspended"}
        if (not isinstance(result, list) or len(result) != len(batch)
                or any(not isinstance(m, dict) or not set(m) <= fields for m in result)):
            raise ValueError("invalid VPN history result")
        output.extend(result)
    return output


def finish_state(state, report, *, daily, changed, update_queue, go_binary=None):
    """Apply only scheduler-owned fields returned by the native finalizer."""
    from locked_geosite_inputs import native
    queue = report.get("research_queue", state.get("research_queue", {})) if update_queue else None
    first = state.get("scheduler_first_observation")
    names = set(queue) if isinstance(queue, dict) else set()
    if isinstance(first, dict):
        names.update(first)
    domains = {h: {"quarantine_status": state["domains"][h].get("quarantine_status")}
               for h in names if h in state["domains"]}
    request = dict(queue=queue, has_queue=update_queue, domains=domains,
                   first=first, has_first="scheduler_first_observation" in state,
                   daily=daily, changed=changed, update_queue=update_queue)
    patch = json.loads(native("vpn-effective-plan", "state-finish",
                              raw=json.dumps(request, allow_nan=False).encode(), go_binary=go_binary))
    expected = set()
    if update_queue:
        expected.add("research_queue")
    if request["has_first"]:
        expected.add("scheduler_first_observation")
    if daily and changed:
        expected.add("schema_version")
    if not isinstance(patch, dict) or set(patch) != expected:
        raise ValueError("invalid VPN State finish result")
    state.update(patch)


def begin_state(state, report, missing, *, daily, go_binary=None):
    """Stage the daily plan and pending work without granting evidence credit."""
    from locked_geosite_inputs import native
    if not daily:
        return
    def project(rows):
        return [{key: row[key] for key in ("host", "cohort", "type") if key in row}
                for row in rows]
    request = dict(day=report["cycle_key"], daily=True, rows=project(report["rows"]),
                   missing=project(missing),
                   state={key: state[key] for key in ("daily_plan", "vpn_pending") if key in state},
                   report={key: report[key] for key in ("scheduler_seen", "scheduler_first_observation")
                           if key in report})
    patch = json.loads(native("vpn-effective-plan", "state-begin",
                              raw=json.dumps(request, allow_nan=False).encode(), go_binary=go_binary))
    allowed = {"daily_plan", "schema_version", "vpn_pending", "scheduler_seen", "scheduler_first_observation"}
    if not isinstance(patch, dict) or not {"daily_plan", "schema_version"} <= set(patch) <= allowed:
        raise ValueError("invalid VPN State begin result")
    state.update(patch)


_HISTORY_RECEIPTS = ("success_receipts", "failure_receipts", "prohibited_receipts", "parking_receipts", "last_cycle_evidence")


def _history_projection(row, *, nested=False):
    # Normalize the historic Python ISO grammar, but never transfer raw
    # receipt bodies, arbitrary evidence dates or recursively nested history.
    if not isinstance(row, dict) or not row:
        return {}
    result = {"source": row.get("source"), "first_source": row.get("first_source")}
    if "first_seen_quality" in row:
        result["first_seen_quality"] = row["first_seen_quality"]
    for key in ("first_seen_at", "last_checked_at"):
        if key in row:
            result[key] = scheduling_stamp(row[key])
    for key in _HISTORY_RECEIPTS:
        if nested and key == "last_cycle_evidence":
            continue
        receipts = row.get(key)
        if isinstance(receipts, dict) and not nested:
            receipts = [receipts]
        if isinstance(receipts, list):
            result[key] = [{"checked_at": scheduling_stamp(r.get("checked_at"))}
                           for r in receipts if isinstance(r, dict)]
    if not nested:
        for key in ("legacy_weekly", "previous_daily_cycle"):
            if isinstance(row.get(key), dict):
                result[key] = _history_projection(row[key], nested=True)
    return result


def history_request(row, *, research=None, checked_at=None, source=None, pending=()):
    def origin(meta):
        if not isinstance(meta, dict):
            return {}
        return {**{k: meta[k] for k in ("first_source", "first_seen_quality") if k in meta},
                "first_seen_at": scheduling_stamp(meta.get("first_seen_at"))}
    return dict(row=_history_projection(row), research=[origin(research), *(origin(m) for m in pending)],
                checked=scheduling_stamp(checked_at), source=source)


def first_observation(row, *, research=None, checked_at=None, source=None):
    return history_batch([history_request(row, research=research, checked_at=checked_at, source=source)])[0]


def backoff_request(row, previous, day, proof, *, published):
    keys = ("last_status", "source", "rule_type", "vpn_failure_kind", "vpn_stability")
    def project(r):
        return {k: r[k] for k in keys if k in r}
    # Preserve Python's exact int vs float and text conversion at the input
    # boundary; the native worker owns classification, count and suspension.
    return dict(backoff=True, current=project(row), previous=project(previous or {}), day=day.isoformat(),
                proof={str(a): {"http": p.get("http"), "error": str(p.get("error") or p.get("reason") or "")}
                       for a,p in proof.items()}, published=published)


def backoff(row, previous, day, proof, *, published):
    row.update(history_batch([backoff_request(row, previous, day, proof, published=published)])[0])


def registration_schedule(rows, day, *, daily, go_binary=None):
    from locked_geosite_inputs import native
    if not rows:
        return {"due": [], "retry": {}}
    result = json.loads(native("vpn-effective-plan", "state-registration",
                               raw=json.dumps(dict(rows=rows, day=day.isoformat(), daily=daily)).encode(),
                               go_binary=go_binary))
    due = result.get("due") if isinstance(result, dict) else None
    if (not isinstance(due, list) or len(due) > 40 or any(not isinstance(h, str) or h not in rows for h in due)
            or len(set(due)) != len(due) or not isinstance(result.get("retry"), dict)
            or set(result["retry"]) != ({"registered", "inconclusive"} if daily else set())):
        raise ValueError("invalid registration schedule result")
    return result


def validate_history_state(state):
    """Validate scheduler-owned State metadata in one native read-only batch."""
    from locked_geosite_inputs import native
    domains = state.get("domains", {})
    if not isinstance(domains, dict):
        raise ValueError("invalid scheduler State domains")
    fields = ("cycle_key", "next_check_after", "vpn_stability", "vpn_failure_kind",
              "vpn_suspended", "published_rule", "source", "registration_retry",
              "quarantine_status", "consecutive_failure_cycles")
    request = {
        "domains": {host: {key: row[key] for key in fields if key in row}
                    if isinstance(row, dict) else row for host, row in domains.items()},
        "scheduler_seen": state.get("scheduler_seen", {}),
        "vpn_pending": state.get("vpn_pending", {}),
        "scheduler_first_observation": state.get("scheduler_first_observation", {}),
    }
    raw = json.dumps(request, allow_nan=False, separators=(",", ":")).encode("utf-8")
    native("vpn-effective-plan", "state-history-validate", raw=raw)


def validate_logical_state(state):
    """Validate bounded logical State structure natively without receipt bodies."""
    from locked_geosite_inputs import native
    fields = (
        "domain", "rule_type", "source", "quarantine_status", "last_status",
        "last_run_id", "last_asns", "consecutive_success_cycles",
        "consecutive_failure_cycles", "consecutive_prohibited_cycles",
        "prohibited_receipts", "cycle_key", "last_week_key", "last_checked_at",
        "next_check_after", "vpn_stability", "vpn_failure_kind", "vpn_suspended",
        "published_rule", "registration_retry",
    )
    domains = state.get("domains", {})
    def project_domain(row):
        if not isinstance(row, dict):
            return row
        projected = {key: row[key] for key in fields if key in row and key != "prohibited_receipts"}
        if "prohibited_receipts" in row:
            receipts = row["prohibited_receipts"]
            # The Go boundary only checks list shape and its <=3 cap. Preserve
            # those facts without sending any receipt content across the boundary.
            if isinstance(receipts, list):
                projected["prohibited_receipts"] = [None] * min(len(receipts), 4)
            else:
                projected["prohibited_receipts"] = "invalid-prohibited-receipts"
        return projected

    projected_domains = (
        {host: project_domain(row) for host, row in domains.items()}
        if isinstance(domains, dict) else domains
    )

    def project_rows(key, fields):
        rows = state.get(key, {})
        if not isinstance(rows, dict):
            return rows
        return {name: {field: row[field] for field in fields if field in row}
                if isinstance(row, dict) else row for name, row in rows.items()}

    archive_fields = ("retirement_operation_id", "quarantine_status", "parking_shadow_only", "domain")
    promotion_fields = ("domain", "quarantine_status", "rule_type", "applied_commit", "applied_at")
    applied = state.get("recovery_applied", {})
    applied_ids = {operation_id: True for operation_id in applied} if isinstance(applied, dict) else applied
    request = {
        "schema_version": state.get("schema_version"),
        "domains": projected_domains,
        "scheduler_seen": state.get("scheduler_seen", {}),
        "vpn_pending": state.get("vpn_pending", {}),
        "scheduler_first_observation": state.get("scheduler_first_observation", {}),
        "retirement_archive": project_rows("retirement_archive", archive_fields),
        "promotion_archive": project_rows("promotion_archive", promotion_fields),
        "recovery_applied": applied_ids,
    }
    if "daily_plan" in state:
        request["daily_plan"] = state["daily_plan"]
    raw = json.dumps(request, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("utf-8")
    native("vpn-effective-plan", "state-validate", raw=raw)


def validate_backoff(row):
    # Compatibility entry point for callers that validate one historical row.
    validate_history_state({"domains": {"validation.example.net": row}})


def scheduling_stamp(value):
    from datetime import datetime, timezone
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            return dt.astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError, AttributeError):
        pass
    return ""


def finalize_request(targets, queue, state, manifest, categories, reviews, excluded, facts, holds,
                     recovery, monitor, *, go_binary=None):
    from locked_geosite_inputs import native
    keys = ("cycle_key", "last_week_key", "last_checked_at", "next_check_after",
            "consecutive_success_cycles", "quarantine_status")
    domains = {h: {**{k: p[k] for k in keys if k in p}, "parking_receipts": bool(p.get("parking_receipts"))}
               for h, p in state["domains"].items()}
    def origins(rows):
        return {h: dict(meta=m, stamp=scheduling_stamp(m.get("first_seen_at"))) for h, m in rows.items()}
    queue_keys = ("first_seen_at", "first_source", "first_seen_quality")
    request = dict(day=manifest["cycle_key"], planned=scheduling_stamp(manifest.get("planned_at")),
        targets=targets, domains=domains, categories=categories, reviews=reviews, excluded=sorted(excluded),
        queue=origins({h: {k: m[k] for k in queue_keys if k in m} for h, m in queue.items()}),
        prior_meta=origins(state.get("scheduler_first_observation", {})), prior_queue=sorted(state.get("research_queue", {})),
        seen=state.get("scheduler_seen", {}), pending={h: {"since": p.get("since")} for h,p in state.get("vpn_pending", {}).items()},
        facts=facts, holds=holds, recovery=recovery, monitor=monitor)
    return json.loads(native("vpn-effective-plan", "finalize", raw=json.dumps(request).encode(), go_binary=go_binary))


def lifecycle_request(command, registry, state, day, *, limit=10, go_binary=None, **extra):
    from locked_geosite_inputs import native
    from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('retired_domains'); validate = _w4_m.validate
    validate(registry)
    if type(limit) is not int or not 0 <= limit <= 10:
        raise ValueError("invalid lifecycle scheduling cap")
    # Project only generation identities, dates and scheduling flags. State
    # receipt validation and registry identity remain independent of this CLI.
    entries = {h: dict(status=e["status"], rule=e["rule"], operation_id=e["operation_id"],
                       next_review_on=e["next_review_on"],
                       restored_on=e["history"][0]["restored_on"] if e["history"] else "")
               for h, e in registry["domains"].items()}
    keys = ("source", "quarantine_status", "retirement_operation_id", "parking_shadow_only",
            "rule_type", "applied_commit", "cycle_key", "next_check_after")
    domains = {}
    for h, prior in state["domains"].items():
        row = {k: prior[k] for k in keys if k in prior}
        if prior:
            row["present"] = True
        if prior.get("parking_receipts"):
            row["parking_receipts"] = True
        # Preserve the legacy reader's accepted ISO timestamp syntax and UTC
        # day, without passing the State receipt history to the scheduler.
        at = scheduling_stamp(prior.get("applied_at"))
        if at:
            row["applied_at"] = at
        domains[h] = row
    observations = {h: {k: r[k] for k in ("operation_id", "status", "next_check_on") if k in r}
                    for h, r in state.get("recovery_observations", {}).items() if r}
    request = dict(day=day, limit=limit, entries=entries, domains=domains, observations=observations,
                   applied=sorted(state.get("recovery_applied", {})), **extra)
    return json.loads(native("vpn-effective-plan", command, raw=json.dumps(request).encode(), go_binary=go_binary))


def scheduler_request(command, targets, domains, seen, day, *, go_binary=None, **extra):
    from locked_geosite_inputs import native
    # Transfer only scheduling fields, not the State evidence history.
    target_fields = ("direct_reasons", "scheduler_degradation")
    prior_fields = ("cycle_key", "last_week_key", "next_check_after", "last_checked_at")
    request = dict(
        targets={h: {**{k: row[k] for k in target_fields if k in row},
                     "research": {"first_seen_at": (row.get("research") or {}).get("first_seen_at")}}
                 for h, row in targets.items()},
        domains={h: {**{k: domains[h][k] for k in prior_fields if k in domains[h]},
                     "parking_receipts": [True] if domains[h].get("parking_receipts") else []}
                 for h in targets if h in domains},
        seen={h: seen[h] for h in targets if h in seen}, day=day.isoformat(), **extra)
    return json.loads(native("vpn-effective-plan", command,
        raw=json.dumps(request).encode(), go_binary=go_binary))


def oldest_dates(targets, domains, seen, day, *, go_binary=None):
    return scheduler_request("oldest", targets, domains, seen, day, go_binary=go_binary)


def schedule_candidates(targets, archived, domains, seen, day, pending, confirm, recovery, monitor, cap, *, go_binary=None):
    return scheduler_request("select", targets, domains, seen, day, go_binary=go_binary,
        archived=sorted(archived), pending={h: {"since": pending[h]["since"]} for h in targets if h in pending},
        confirm=sorted(confirm), recovery=sorted(recovery), monitor=sorted(monitor), cap=cap)


def select_candidates(*args, **kwargs):
    result = schedule_candidates(*args, **kwargs)
    return set(result["keep"]), {int(k): v for k, v in result["lanes"].items()}


def prescreen(suspended,published,day,*,counters=None,go_binary=None):
    from locked_geosite_inputs import native
    request=dict(suspended=list(suspended),published=list(published),day=day.isoformat())
    rows=json.loads(native("vpn-effective-plan","prescreen",raw=json.dumps(request).encode(),go_binary=go_binary))
    result={}
    for row in rows:
        health=row["health"]
        if counters is not None:
            if health is None:
                counters.incomplete()
            else:
                counters.merge(row["operation_counts"])
        result[row["host"]]=health or {}
    return result
