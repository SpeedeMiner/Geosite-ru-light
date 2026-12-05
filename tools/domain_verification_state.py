#!/usr/bin/env python3
"""Versioned, evidence-only quarantine. Never edits routing rules."""
from datetime import date, datetime, timedelta
from concurrent.futures import ThreadPoolExecutor
import json
import re
import time
from pathlib import Path
from weekly_vpn_plan import valid_host, compacted
from weekly_vpn_classify import SUCCESS, FAILURE, PROHIBITED, DEGRADED
from weekly_run import weekly_report, ANCHOR

SOURCE={"weekly_unknown":"unknown_rotation","weekly_delta":"external_candidate",
        "weekly_hold":"external_candidate","corporate_audit":"corporate_audit"}
STATES={"active","quarantined","ready_for_promotion","ready_for_unregistered_exclusion","promoted","excluded"}
VERDICTS=SUCCESS|FAILURE|PROHIBITED|{DEGRADED,"INFRASTRUCTURE","UNREGISTERED"}

def empty():
    return {"schema_version":1,"domains":{}}

def validate(state):
    if state.get("schema_version")!=1 or not isinstance(state.get("domains"),dict):
        raise ValueError("invalid quarantine schema")
    if len(state["domains"])>20000:
        raise ValueError("quarantine state size limit")
    for host,row in state["domains"].items():
        if (not valid_host(host) or compacted(host) or row.get("domain")!=host
                or row.get("rule_type") not in ("full:","domain:")
                or row.get("source") not in SOURCE.values()
                or row.get("quarantine_status") not in STATES
                or row.get("last_status") not in VERDICTS
                or not re.fullmatch(r"[0-9]+",str(row.get("last_run_id","")))
                or not isinstance(row.get("last_asns"),list)
                or any(not str(a).isdecimal() or int(a)<=0 for a in row["last_asns"])
                or len(set(row["last_asns"]))<2
                or any(type(row.get(key)) is not int or not 0<=row[key]<=10000
                       for key in ("consecutive_success_cycles","consecutive_failure_cycles"))):
            raise ValueError("invalid quarantine row: "+host)
        date.fromisoformat(row["last_week_key"])
        datetime.fromisoformat(row["last_checked_at"].replace("Z","+00:00"))
    return state

REGISTRATION_DOMAIN_TIMEOUT = 45
REGISTRATION_BUDGET = 360

def update(state,report,registration,workers=4,*,budget=REGISTRATION_BUDGET,clock=time.monotonic):
    if workers<1 or workers>4 or budget<0:
        raise ValueError("invalid registration budget")
    # A complete trusted schedule run only. No credit from a manual run,
    # incomplete result matrix, or old aiohttp artifacts.
    validate(state)
    if (report.get("schema_version")!=2 or not weekly_report(report)
            or report.get("errors") or report.get("skipped")
            or report.get("utls_complete")!=report.get("targets")
            or not re.fullmatch(r"[0-9]+",str(report.get("source_run","")))):
        raise ValueError("incomplete or non-scheduled uTLS evidence")
    week=date.fromisoformat(report["week_key"])
    if week.weekday()!=0:
        raise ValueError("week key must be Monday")
    run=str(report["source_run"])
    rows=report["rows"]
    if len(rows)!=report["targets"] or len({r["host"] for r in rows})!=len(rows):
        raise ValueError("report partition mismatch")
    out=json.loads(json.dumps(state))
    changed=[]
    for r in rows:
        host=r["host"]
        verdicts=r.get("asn_verdicts",{})
        values=set(verdicts.values())
        asns=sorted(str(a) for a in verdicts)
        if (not valid_host(host) or compacted(host) or r.get("cohort") not in SOURCE
                or r.get("rule_type") not in ("full","domain") or r.get("utls_complete") is not True
                or len(asns)<2 or len(set(asns))<2 or any(not a.isdecimal() or int(a)<=0 for a in asns)
                or not values<=VERDICTS):
            raise ValueError("invalid quarantine evidence: "+host)
        if DEGRADED in values:
            continue  # no credit, no reset, no registry check for this row
        checked=datetime.fromisoformat(r["last_checked_at"].replace("Z","+00:00"))
        early=(report.get("event")=="workflow_dispatch" and report.get("full_weekly_run") is True
               and week==ANCHOR and ANCHOR-timedelta(days=2)<=checked.date()<ANCHOR)
        if checked.tzinfo is None or not (early or week<=checked.date()<week+timedelta(days=7)):
            raise ValueError("observation outside scheduled week")
        prior=out["domains"].get(host)
        replace_early=bool(prior and prior.get("early_rehearsal") is True and not early
                           and report.get("event")=="schedule" and prior["last_week_key"]==week.isoformat())
        if prior and (prior["last_run_id"]==run or (date.fromisoformat(prior["last_week_key"])>=week and not replace_early)):
            continue
        if prior and prior["quarantine_status"] in ("promoted","excluded"):
            continue
        source=SOURCE[r["cohort"]]
        # A missed expected cycle or a changed rule/cohort invalidates a streak.
        interval=63 if source=="unknown_rotation" else 7
        continuous=bool(prior and prior["source"]==source and prior["rule_type"]==r["rule_type"]+":"
                        and week-date.fromisoformat(prior["last_week_key"])==timedelta(days=interval))
        good=prior["consecutive_success_cycles"] if continuous else 0
        bad=prior["consecutive_failure_cycles"] if continuous else 0
        if len(values)>1 or values & PROHIBITED or r.get("contradictory") is True:
            good=bad=0
            status="quarantined"
            verdict=next((v for v in ("PARKED","HTTPS_INVALID","HTTP_ONLY","HTTPS_DOWNGRADE","GEO_OR_WAF_BLOCKED") if v in values),"UNKNOWN")
        elif values<=SUCCESS and len(values)==1:
            good+=1;bad=0
            status="ready_for_promotion" if good>=2 and source!="unknown_rotation" else "active"
            verdict=next(iter(values))
        elif values<=FAILURE and len(values)==1:
            good=0;bad+=1;status="quarantined";verdict=next(iter(values))
        else:
            good=bad=0;status="quarantined";verdict="UNKNOWN"
        row=dict(domain=host,rule_type=r["rule_type"]+":",source=source,
                 consecutive_success_cycles=good,consecutive_failure_cycles=bad,
                 last_run_id=run,last_week_key=week.isoformat(),last_status=verdict,
                 last_asns=asns,last_checked_at=checked.isoformat(),quarantine_status=status)
        # New stage-3 receipts preserve bounded evidence across cycles.
        # Old counters alone cannot authorize automatic changes.
        if early:
            row["early_rehearsal"]=True
        if source=="unknown_rotation" and values in ({"PARKED"},{"HTTP_ONLY"}) and not r.get("contradictory"):
            row["manual_removal_review"]=True
        proof=r.get("cycle_evidence") or {}
        cycle=dict(run_id=run,source_sha=report.get("source_sha"),week_key=week.isoformat(),
                   verdict=verdict,asns=proof,reasons=r.get("direct_reasons",[]),
                   early_rehearsal=early,
                   research=r.get("research"),core_snapshot=r.get("core_snapshot"))
        if good:
            previous=prior.get("success_receipts",[]) if continuous and prior else []
            row["success_receipts"]=(previous+[cycle])[-2:]
        if bad:
            previous=prior.get("failure_receipts",[]) if continuous and prior else []
            row["failure_receipts"]=(previous+[cycle])[-3:]
        out["domains"][host]=row
        changed.append(host)
        if bad>=3:
            row["registration_pending"]=True
    # One real weekly update can drain at most 40 due registrations. Never
    # process backlog on a same-week rerun. Archived published UNKNOWN has
    # priority; additional candidate checks remain durable until next week.
    due=sorted((h for h,r in out["domains"].items()
                if r.get("registration_pending") is True and
                r["consecutive_failure_cycles"]>=3 and r["quarantine_status"]=="quarantined"),
               key=lambda h:(out["domains"][h]["source"]!="unknown_rotation",
                             out["domains"][h]["last_week_key"],h))[:40] if changed else []
    # Submit only one bounded wave at a time. Reserve the full per-domain
    # deadline plus a small margin before launching any additional work.
    # The production callback is a subprocess with a hard 45s timeout.
    # Never enqueue the entire backlog in an executor.
    deadline=clock()+budget
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for start in range(0,len(due),workers):
            if deadline-clock()<REGISTRATION_DOMAIN_TIMEOUT+2:
                break
            wave=due[start:start+workers]
            for host,result in zip(wave,pool.map(registration,wave)):
                row=out["domains"][host]
                row["registration"]=result
                row["registration_checked_week"]=week.isoformat()
                row["registration_pending"]=False
                if result.get("status")=="unregistered":
                    row["last_status"]="UNREGISTERED"
                    row["quarantine_status"]="ready_for_unregistered_exclusion"
                if host not in changed:
                    changed.append(host)
    if changed and "research_queue" in report:
        queue=report["research_queue"]
        if not isinstance(queue,dict) or len(queue)>2000 or any(not valid_host(h) or compacted(h) for h in queue):
            raise ValueError("invalid durable research queue")
        out["research_queue"]=queue
    validate(out)
    return out,changed

def report_text(state,changed):
    lines=["# Weekly domain verification quarantine","",
           "Evidence only — no routing rules or exclusions have been changed.","",
           "| Domain | Source | Status | Success cycles | Failure cycles | Decision |",
           "|---|---|---|---:|---:|---|"]
    for host in sorted(changed):
        r=state["domains"][host]
        lines.append(f'| {host} | {r["source"]} | {r["last_status"]} | {r["consecutive_success_cycles"]} | {r["consecutive_failure_cycles"]} | {r["quarantine_status"]}' + (" (registration queued)" if r.get("registration_pending") else "") + " |")
    lines.extend(["","## Manual-only removal review"])
    manual=[h for h in changed if state["domains"][h].get("manual_removal_review")]
    lines.extend([f"- {h}: {state['domains'][h]['last_status']} (no automatic exclusion)" for h in sorted(manual)] or ["None"])
    lines.extend(["", f"Deferred registration checks: {sum(r.get('registration_pending') is True for r in state['domains'].values())}"])
    if not changed:
        lines.insert(5,"| — | — | No new cycles (idempotent) | — | — | — |")
    return "\n".join(lines)+"\n"
