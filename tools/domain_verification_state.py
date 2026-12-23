#!/usr/bin/env python3
"""Versioned, evidence-only quarantine. Never edits routing rules."""
from datetime import date, datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_address
import json
import re
import time
from pathlib import Path
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('weekly_vpn_classify'); PROHIBITED = _w4_m.PROHIBITED
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('parking_lifecycle'); validate_parking = _w4_m.validate_parking; valid_scope = _w4_m.valid_scope; parking_scope_hosts = _w4_m.parking_scope_hosts
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('parking_fingerprints'); REGISTRY_PATH = _w4_m.REGISTRY_PATH
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('weekly_vpn_evidence_contract'); EVIDENCE_VERSION = _w4_m.VERSION; omitted_targets = _w4_m.omitted_targets
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('weekly_vpn_scheduler'); first_observation = _w4_m.first_observation; history_request = _w4_m.history_request; history_batch = _w4_m.history_batch; validate_logical_state = _w4_m.validate_logical_state
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('parking_recovery'); RECOVERY_COHORT = _w4_m.COHORT; validate_recovery = _w4_m.validate_state; recovery_request = _w4_m.recovery_request; apply_recovery = _w4_m.apply_recovery
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('parking_monitor'); MONITOR_COHORT = _w4_m.COHORT; monitor_archive_request = _w4_m.monitor_archive_request; apply_monitor_archive = _w4_m.apply_monitor_archive

SOURCE={"weekly_unknown":"unknown_rotation","weekly_delta":"external_candidate",
        "weekly_hold":"external_candidate","corporate_audit":"corporate_audit",MONITOR_COHORT:MONITOR_COHORT}
STATES={"active","quarantined","ready_for_promotion","ready_for_unregistered_exclusion","promoted","excluded","evicted","parking_quarantine","ready_for_parked_exclusion"}

ALLOWED_DIRECT_REASONS={"corporate_san_or_seed","trusted_external_ru_feed","direct_traffic_candidate","ru_asn_ip"}
SHA=re.compile(r"[0-9a-f]{64}")
OID=re.compile(r"[0-9a-f]{40}")

def public(value):
    try:
        ip=ip_address(value)
        return ip.is_global and not ip.is_multicast and not ip.is_reserved
    except (ValueError,TypeError):
        return False

def _receipt_ips(cycles):
    # Keep the interpreter's public-address policy independent of State claims.
    return {ip for cycle in cycles if isinstance(cycle, dict)
            for a in (cycle.get("asns") or {}).values() if isinstance(a, dict)
            for ip in (a.get("exit_ip"), a.get("ip")) if isinstance(ip, str) and public(ip)}


def _admission(mode, **request):
    from promotion_transaction_journal import journal_release
    return journal_release("evidence-" + mode, **request)


def _row_ips(row, key="success_receipts"):
    cycles = row.get(key)
    return sorted(_receipt_ips(cycles)) if isinstance(cycles, list) else []


def verified_cycle(cycle, allowed, positive):
    if not isinstance(cycle, dict):
        return False
    try:
        ips = sorted(_receipt_ips([cycle]))
    except (TypeError, AttributeError):
        return False
    return _admission("cycle", cycle=cycle, allowed=sorted(allowed), positive=positive, public_ips=ips)


def typed_receipts(mode, cycles, *, verify=None, **request):
    # Keep the same trusted public-IP boundary as ordinary receipts. The
    # optional compatibility callback may narrow, never relax, native proof.
    if not isinstance(cycles, list) or not 1 <= len(cycles) <= 3:
        return False
    try:
        ips = sorted(_receipt_ips(cycles))
        if verify is not None and verify is not verified_cycle:
            if not all(isinstance(c, dict) and verify(c, {c.get("verdict")}, True)
                       for c in cycles):
                return False
    except (TypeError, AttributeError, ValueError):
        return False
    return _admission(mode, cycles=cycles, public_ips=ips, **request)


def streak(row, key, count, interval, allowed, positive, *, daily=False):
    try:
        ips = _row_ips(row, key)
    except (TypeError, AttributeError):
        return None
    if _admission("streak", row=row, key=key, count=count, interval=interval,
                  allowed=sorted(allowed), positive=positive, daily=daily, public_ips=ips):
        return row[key]
    return None


def reason_set(host, cycle, source, seeds, traffic):
    return set(_admission("reasons", host=host, cycle=cycle, source=source,
                          seeds=sorted(seeds), traffic=sorted(traffic)) or [])


def published(row):
    return row.get("source")=="unknown_rotation" or row.get("published_rule") is True

def registration_key(row):
    return "registration_pending" if published(row) else "candidate_registration_pending"

def promotion_eligibility(row, *, seeds=None, traffic=None):
    """State and auto-promotion share native receipt and reason predicates."""
    try:
        ips = _row_ips(row)
    except (TypeError, AttributeError):
        return "missing_verified_success_receipts"
    return _admission("eligibility", row=row, public_ips=ips,
                      seeds=None if seeds is None else sorted(seeds),
                      traffic=None if traffic is None else sorted(traffic)) or None


def reclassify_legacy_batch(items, *, seeds=None, traffic=None):
    # Only trusted updates invoke this migration. Skip rows with no work.
    from locked_geosite_inputs import native
    candidates=[]
    for host,row in items:
        status=row["quarantine_status"]
        if status in ("promoted","excluded","evicted") or not (
                (status=="ready_for_promotion" and row.get("cycle_key")) or
                (not published(row) and (row.get("registration_pending") is True or
                                         status=="ready_for_unregistered_exclusion"))):
            continue
        candidates.append((host,row))
    changed=[]
    for start in range(0,len(candidates),64):
        batch=candidates[start:start+64]
        request=dict(rows=[dict(row=row,public_ips=_row_ips(row)) for _,row in batch],
                     seeds=None if seeds is None else sorted(seeds),
                     traffic=None if traffic is None else sorted(traffic))
        result=json.loads(native("vpn-effective-plan","state-legacy",
                                 raw=json.dumps(request,allow_nan=False).encode()))
        if not isinstance(result,list) or len(result)!=len(batch) or any(not isinstance(r,dict) for r in result):
            raise ValueError("invalid legacy State result")
        for (host,row),updated in zip(batch,result):
            if updated!=row:
                row.clear()
                row.update(updated)
                changed.append(host)
    return changed

def reclassify_legacy(row, *, seeds=None, traffic=None):
    return bool(reclassify_legacy_batch([(row.get("domain"),row)],seeds=seeds,traffic=traffic))

def empty():
    return {"schema_version":1,"domains":{}}

def validate(state):
    from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('weekly_vpn_daily_budget'); validate_plan_binding = _w4_m.validate
    validate_plan_binding(state)
    # Structural State and scheduler metadata are one bounded native read-only
    # validation. Receipt bodies stay outside this projection; independent
    # parking/recovery proof validators remain the authority for those records.
    validate_logical_state(state)
    for row in state["domains"].values():
        validate_parking(row, verified_cycle)
    for row in state.get("retirement_archive", {}).values():
        validate_parking(row, verified_cycle)
    validate_recovery(state)
    return state

def utc_time(value):
    dt=datetime.fromisoformat(value.replace("Z","+00:00"))
    if dt.tzinfo is None:
        raise ValueError("timezone required")
    return dt.astimezone(timezone.utc)

REGISTRATION_DOMAIN_TIMEOUT = 45
REGISTRATION_BUDGET = 360

def update(state,report,registration,workers=4,*,budget=REGISTRATION_BUDGET,clock=time.monotonic,registration_batch=None,parking_scope_batch=None,retirement_registry=None,seeds=None,traffic=None):
    if workers<1 or workers>4 or budget<0:
        raise ValueError("invalid registration budget")
    # A complete trusted schedule run only. No credit from a manual run,
    # incomplete result matrix, or old aiohttp artifacts.
    validate(state)
    missing=omitted_targets(report)
    missing_hosts={r['host'] for r in missing}
    daily=bool(report.get("cycle_key"))
    if not daily and any(r.get("cycle_key") for r in state["domains"].values()):
        raise ValueError("legacy report cannot update daily state")
    week=date.fromisoformat(report["cycle_key"] if daily else report["week_key"])
    if not daily and week.weekday()!=0:
        raise ValueError("week key must be Monday")
    run=str(report["source_run"])
    rows=report["rows"]
    out=json.loads(json.dumps(state))
    from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('weekly_vpn_scheduler'); begin_state = _w4_m.begin_state
    begin_state(out, report, missing, daily=daily)
    # An outstanding omitted target remains protected until its next
    # observation actually earns credit (including the 20-hour gate).
    pending=out.get("vpn_pending",{}) if daily else {}
    changed=[]
    credited=False
    if any(r.get("cohort") in {RECOVERY_COHORT,MONITOR_COHORT} for r in rows):
        if retirement_registry is None:
            raise ValueError("recovery requires checked-in registry")
        from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('retired_domains'); validate_registry = _w4_m.validate
        validate_registry(retirement_registry)
    # Reclassify before processing a fresh day's observations, so an already
    # confirmed unpublished absence cannot be accidentally resurrected by a
    # legacy plan. No mutation of the caller's State or read-only validation.
    if daily and state.get("daily_plan",{}).get("cycle_key")!=week.isoformat():
        changed.extend(reclassify_legacy_batch(((h,r) for h,r in out["domains"].items()
                                               if h not in missing_hosts and h not in pending),
                                              seeds=seeds,traffic=traffic))
    # Admit the report and compute credit in one native pass. Registry-backed
    # recovery and terminal archive transitions still require their own proofs.
    from locked_geosite_inputs import native
    def credit_projection(row):
        if not row:
            return None
        keys=("cycle_key","last_week_key","source","rule_type","published_rule","last_run_id",
              "early_rehearsal","consecutive_success_cycles","consecutive_failure_cycles","quarantine_status")
        result={k:row[k] for k in keys if k in row}
        if row.get("last_checked_at"):
            result["last_checked_at"]=utc_time(row["last_checked_at"]).isoformat()
        if row.get("previous_daily_cycle"):
            result["previous_daily_cycle"]=credit_projection(row["previous_daily_cycle"])
        return result
    report_keys=("schema_version","event","full_weekly_run","errors","skipped","targets",
                 "utls_complete","source_run","source_sha","cycle_key","week_key","evidence_contract","plan_sha256")
    row_keys=("host","cohort","rule_type","asn_verdicts","utls_complete","last_checked_at",
              "published_rule","contradictory")
    admission=dict(report={k:report[k] for k in report_keys if k in report},
                   rows=[{k:r[k] for k in row_keys if k in r} for r in rows],
                   missing=missing,has_daily=daily,
                   prior={r["host"]:credit_projection(out["domains"].get(r["host"])) for r in rows})
    admission["report"]["source_run"]=str(report["source_run"])
    recovery={}
    archive={}
    for r,projected in zip(rows,admission["rows"]):
        host=r["host"]
        if r.get("cohort")==RECOVERY_COHORT:
            request=recovery_request(out,retirement_registry,report,r,seeds=seeds,traffic=traffic)
            recovery[host]=request
            # Recovery uses the same admitted row and normalized timestamp.
            projected.update(request["row"])
        elif (r.get("cohort")==MONITOR_COHORT
              and out["domains"].get(host,{}).get("quarantine_status") in ("excluded","promoted")
              and "VPN_EXIT_DEGRADED" not in (r.get("asn_verdicts") or {}).values()):
            archive[host]=monitor_archive_request(out,host,retirement_registry,week.isoformat())
    # The native transition owns admission, recovery/archive decisions and
    # observation assembly. Python supplies independently classified addresses
    # and normalized historical timestamps, then applies only bounded results.
    contexts={}
    for r in rows:
        host=r["host"]
        source=SOURCE.get(r.get("cohort"))
        if not source:
            continue
        try:
            checked=(utc_time(r["last_checked_at"]) if daily else
                     datetime.fromisoformat(r["last_checked_at"].replace("Z","+00:00")))
            origin=out["domains"].get(host)
            research=(report.get("research_queue",{}).get(host) or
                      state.get("research_queue",{}).get(host) or r.get("research"))
            history=history_request(origin,research=research,checked_at=checked.isoformat(),source=source,
                pending=(state.get("scheduler_first_observation",{}).get(host),
                         out.get("scheduler_first_observation",{}).get(host)))
            cycles=[{"asns":r.get("cycle_evidence") or {}}]
            for snapshot in (origin or {},(origin or {}).get("previous_daily_cycle") or {}):
                for key in ("success_receipts","parking_receipts"):
                    cycles.extend(snapshot.get(key) or [])
            public_allowed=sorted(_receipt_ips(cycles))
        except (KeyError,TypeError,ValueError,AttributeError):
            # Skipped rows need no context. Native admission requires it for
            # every observation and fails closed if preparation failed.
            continue
        keys=("host","rule_type","published_rule","cohort","asn_verdicts","contradictory",
              "cycle_evidence","direct_reasons","research","core_snapshot","manual_hold")
        contexts[host]=dict(row={k:r[k] for k in keys if k in r},prior=origin or {},
            checked=checked.isoformat(),history=history,public_allowed=public_allowed)
    transitions=json.loads(native("vpn-effective-plan","state-transitions",
        raw=json.dumps(dict(admission=admission,recovery=recovery,archive=archive,
                            registry=str(REGISTRY_PATH),observe=contexts,
                            seeds=None if seeds is None else sorted(seeds),
                            traffic=None if traffic is None else sorted(traffic)),allow_nan=False).encode()))
    if (not isinstance(transitions,list) or len(transitions)!=len(rows)
            or any(not isinstance(t,dict) or not isinstance(t.get("admission"),dict)
                   or t["admission"].get("action") not in ("observe","archive_observe","skip","recover")
                   for t in transitions)):
        raise ValueError("invalid VPN State admission result")
    for r,transition in zip(rows,transitions):
        action=transition["admission"]["action"]
        host=r["host"]
        if action=="recover":
            if apply_recovery(out,host,recovery[host]["entry"],transition["recovery"]):
                pending.pop(host,None)
                changed.append(host)
            continue
        if action=="skip":
            continue
        row=transition.get("row")
        if not isinstance(row,dict) or row.get("domain")!=host:
            raise ValueError("invalid VPN observation result")
        if action=="archive_observe" and not apply_monitor_archive(out,host,transition["archive"]):
            raise ValueError("monitor cannot reopen incomplete terminal generation")
        out["domains"][host]=row
        pending.pop(host,None)
        credited=True
        if host not in changed:
            changed.append(host)
    if credited:
        migrated=reclassify_legacy_batch(((h,r) for h,r in out["domains"].items()
                                         if h not in missing_hosts and h not in pending),
                                        seeds=seeds,traffic=traffic)
        changed.extend(h for h in migrated if h not in changed)
    # One real weekly update can drain at most 40 due registrations. Never
    # process backlog on a same-week rerun. Archived published UNKNOWN has
    # priority; additional candidate checks remain durable until next week.
    # State retains negative-evidence authorization; native scheduling owns
    # only the retry calendar, deterministic priority and batch cap.
    fields=("source","published_rule","cycle_key","last_week_key","registration_retry",
            "registration_pending","candidate_registration_pending","consecutive_failure_cycles","quarantine_status")
    plan=dict(day=week.isoformat(),daily=daily,credited=credited,
              last_cycle=out.get("last_registration_cycle") or "",
              domains={h:{k:r[k] for k in fields if k in r} for h,r in out["domains"].items()} if credited else {},
              missing=sorted(missing_hosts),pending=sorted(pending))
    registry_schedule=json.loads(native("vpn-effective-plan","state-registration-plan",
        raw=json.dumps(plan,allow_nan=False).encode()))
    due=registry_schedule.get("due") if isinstance(registry_schedule,dict) else None
    if (not isinstance(due,list) or len(due)>40 or len(set(due))!=len(due)
            or any(not isinstance(h,str) or h not in out["domains"] for h in due)
            or not isinstance(registry_schedule.get("retry"),dict)):
        raise ValueError("invalid native registration plan")
    def apply_registration(results, *, scope=False):
        if not results:
            return
        from locked_geosite_inputs import native
        request=dict(day=week.isoformat(),run=run,daily=daily,scope=scope,
                     rows={h:out["domains"][h] for h in results},results=results,
                     retry=registry_schedule["retry"] if daily else {})
        patches=json.loads(native("vpn-effective-plan","state-registration-apply",
                                  raw=json.dumps(request,allow_nan=False).encode()))
        if not isinstance(patches,dict) or not set(patches)<=set(results):
            raise ValueError("invalid registration patches")
        for host,patch in patches.items():
            row=out["domains"][host]
            if not scope:
                row.pop("registration_retry",None)
            row.update(patch)
            if host not in changed:
                changed.append(host)
    deadline=clock()+budget
    if registration_batch is not None:
        if due and deadline-clock()>=REGISTRATION_DOMAIN_TIMEOUT+2:
            if daily:
                out["last_registration_cycle"]=week.isoformat()
            results=registration_batch(due,budget=max(0,deadline-clock()))
            apply_registration({host:results[host] for host in due if host in results})
    else:
        # Compatibility for injected per-host callbacks and historical tests.
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for start in range(0,len(due),workers):
                if deadline-clock()<REGISTRATION_DOMAIN_TIMEOUT+2:
                    break
                if daily:
                    out["last_registration_cycle"]=week.isoformat()
                wave=due[start:start+workers]
                apply_registration(dict(zip(wave,pool.map(registration,wave))))
    # Spend only unused registration budget, never starve unregistered checks.
    # Scope is current-day only and only exact Full rules can qualify.
    if daily and parking_scope_batch is not None and report.get("event")=="schedule" and deadline-clock()>=REGISTRATION_DOMAIN_TIMEOUT+2:
        scope_hosts=parking_scope_hosts(out["domains"],missing_hosts,pending,week.isoformat(),run)
        if scope_hosts:
            results=parking_scope_batch(scope_hosts,budget=max(0,deadline-clock()))
            apply_registration({h:results[h] for h in scope_hosts if h in results},scope=True)
    update_queue=((changed or (daily and out.get("daily_plan")!=state.get("daily_plan")))
                  and ("research_queue" in report or "research_queue" in out))
    if credited:
        legacy=[(host,row) for host,row in out["domains"].items() if "first_seen_at" not in row]
        requests=[history_request(row,research=out.get("research_queue",{}).get(host)) for host,row in legacy]
        for (_,row),meta in zip(legacy,history_batch(requests)):
            row.update(meta)
    from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('weekly_vpn_scheduler'); finish_state = _w4_m.finish_state
    finish_state(out, report, daily=daily, changed=bool(changed), update_queue=bool(update_queue))
    validate(out)
    return out,changed

def report_text(state,changed):
    lines=["# Daily domain verification quarantine","",
           "Evidence only \u2014 no routing rules or exclusions have been changed.","",
           "| Domain | Source | Status | Success cycles | Failure cycles | Decision |",
           "|---|---|---|---:|---:|---|"]
    for host in sorted(changed):
        r=state["domains"][host]
        lines.append(f'| {host} | {r["source"]} | {r["last_status"]} | {r["consecutive_success_cycles"]} | {r["consecutive_failure_cycles"]} | {r["quarantine_status"]}' + (" (registration queued)" if r.get(registration_key(r)) else "") + " |")
    lines.extend(["","## Manual-only removal review"])
    manual=[h for h in changed if state["domains"][h].get("manual_removal_review")]
    lines.extend([f"- {h}: {state['domains'][h]['last_status']} (no automatic exclusion)" for h in sorted(manual)] or ["None"])
    lines.extend(["", f"Deferred registration checks: {sum(r.get(registration_key(r)) is True for r in state['domains'].values())}"])
    if not changed:
        lines.insert(5,"| \u2014 | \u2014 | No new cycles (idempotent) | \u2014 | \u2014 | \u2014 |")
    return "\n".join(lines)+"\n"
