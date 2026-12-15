#!/usr/bin/env python3
"""Versioned, evidence-only quarantine. Never edits routing rules."""
from datetime import date, datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_address
import json
import re
import time
from pathlib import Path
from weekly_vpn_plan import valid_host, compacted, DAILY_CANDIDATE_CAP, DAILY_PLAN_CAP
from weekly_vpn_classify import SUCCESS, FAILURE, PROHIBITED, DEGRADED
from weekly_run import weekly_report, ANCHOR
from parking_lifecycle import update_parking, validate_parking, valid_scope
from weekly_vpn_evidence_contract import VERSION as EVIDENCE_VERSION, omitted_targets
from weekly_vpn_scheduler import backoff, validate_backoff, SEEN_CAP
from parking_recovery import COHORT as RECOVERY_COHORT, RECOVERY_CAP, validate_state as validate_recovery, record as record_recovery
from parking_monitor import COHORT as MONITOR_COHORT,CAP as MONITOR_CAP,archive_restored,archive_promoted

SOURCE={"weekly_unknown":"unknown_rotation","weekly_delta":"external_candidate",
        "weekly_hold":"external_candidate","corporate_audit":"corporate_audit",MONITOR_COHORT:MONITOR_COHORT}
STATES={"active","quarantined","ready_for_promotion","ready_for_unregistered_exclusion","promoted","excluded","evicted","parking_quarantine","ready_for_parked_exclusion"}
VERDICTS=SUCCESS|FAILURE|PROHIBITED|{DEGRADED,"INFRASTRUCTURE","UNREGISTERED"}

# Scheduling hints only; never registry evidence or permission to exclude.
REGISTRATION_RETRY_DAYS={"inconclusive":3,"registered":7}


def retry_date(hint):
    if not isinstance(hint,dict) or set(hint)!={"status","checked_cycle","next_cycle"}:
        raise ValueError("invalid registration retry hint")
    status=hint["status"]
    if not isinstance(status,str) or status not in REGISTRATION_RETRY_DAYS:
        raise ValueError("invalid registration retry status")
    checked=date.fromisoformat(hint["checked_cycle"])
    due=date.fromisoformat(hint["next_cycle"])
    if (checked.isoformat()!=hint["checked_cycle"] or due.isoformat()!=hint["next_cycle"]
            or due!=checked+timedelta(days=REGISTRATION_RETRY_DAYS[status])):
        raise ValueError("invalid registration retry interval")
    return due


def registration_due(row,cycle):
    hint=row.get("registration_retry")
    if hint is None:
        return True
    due=retry_date(hint)
    if date.fromisoformat(hint["checked_cycle"])>cycle:
        raise ValueError("registration retry hint from future cycle")
    return cycle>=due


ALLOWED_DIRECT_REASONS={"corporate_san_or_seed","trusted_external_ru_feed","direct_traffic_candidate","ru_asn_ip"}
SHA=re.compile(r"[0-9a-f]{64}")
OID=re.compile(r"[0-9a-f]{40}")

def public(value):
    try:
        ip=ip_address(value)
        return ip.is_global and not ip.is_multicast and not ip.is_reserved
    except (ValueError,TypeError):
        return False

def verified_cycle(cycle, allowed, positive):
    if (not isinstance(cycle,dict) or cycle.get("early_rehearsal") is True or cycle.get("verdict") not in allowed
            or not str(cycle.get("run_id","")).isdecimal()
            or not OID.fullmatch(str(cycle.get("source_sha","")))):
        return False
    asns=cycle.get("asns")
    if not isinstance(asns,dict) or len(asns)<2:
        return False
    if any(not str(a).isdecimal() or int(a)<=0 or not isinstance(x,dict) for a,x in asns.items()):
        return False
    if len({int(a) for a in asns})!=len(asns):
        return False
    if len({x.get("exit_ip") for x in asns.values()})<2:
        return False
    return all(x.get("verdict")==cycle["verdict"] and public(x.get("exit_ip"))
               and SHA.fullmatch(str(x.get("sha256",""))) and
               (not positive or (x.get("dns") is True and x.get("tls") is True and public(x.get("ip"))))
               for x in asns.values())

def streak(row,key,count,interval,allowed,positive,*,daily=False):
    cycles=row.get(key,[])
    if not isinstance(cycles,list) or len(cycles)!=count or not all(verified_cycle(x,allowed,positive) for x in cycles):
        return None
    try:
        field="cycle_key" if daily else "week_key"
        weeks=[date.fromisoformat(x[field]) for x in cycles]
        if daily:
            times=[utc_time(x["checked_at"]) for x in cycles]
            if any(t.date()!=d for t,d in zip(times,weeks)) or any(b-a<timedelta(hours=20) for a,b in zip(times,times[1:])):
                return None
            if interval==9 and times[-1]-times[0]<timedelta(days=27):
                return None
    except (KeyError,ValueError,TypeError,AttributeError):
        return None
    if ((not daily and any(w.weekday()!=0 for w in weeks)) or
            any(b-a!=timedelta(days=interval) for a,b in zip(weeks,weeks[1:])) or
            len({x["run_id"] for x in cycles})!=count or
            cycles[-1][field]!=row.get("cycle_key" if daily else "last_week_key") or
            str(cycles[-1]["run_id"])!=str(row["last_run_id"]) or
            set(map(str,row["last_asns"]))!=set(cycles[-1]["asns"])):
        return None
    return cycles

def reason_set(host,cycle,source,seeds,traffic):
    reasons=set(cycle.get("reasons",[]))
    allowed=set()
    core=cycle.get("core_snapshot")
    if ("ru_asn_ip" in reasons and isinstance(core,dict) and
            core.get("repository")=="SpeedeMiner/Geoip-ru-server" and
            all(a.get("ru_core") is True for a in cycle["asns"].values())):
        asset=core.get("assets",{}).get("geoip_RU_company_asn_core_bgp_prefixes.txt",{})
        if SHA.fullmatch(str(asset.get("sha256",""))):
            allowed.add("ru_asn_ip")
    research=cycle.get("research") or {}
    if ("corporate_san_or_seed" in reasons and source=="corporate_audit" and
            set(research.get("seeds",[]))&seeds and
            set(research.get("signals",[]))&{"TLS_SAN","CT_SAN"}):
        allowed.add("corporate_san_or_seed")
    if "trusted_external_ru_feed" in reasons and source=="external_candidate":
        allowed.add("trusted_external_ru_feed")
    if "direct_traffic_candidate" in reasons and host in traffic:
        allowed.add("direct_traffic_candidate")
    return allowed



def published(row):
    return row.get("source")=="unknown_rotation" or row.get("published_rule") is True

def registration_key(row):
    return "registration_pending" if published(row) else "candidate_registration_pending"

def promotion_eligibility(row, *, seeds=None, traffic=None):
    """State and auto-promotion share exact receipt and reason predicates."""
    receipts=row.get("success_receipts",[])
    if published(row) or row.get("consecutive_success_cycles",0)<2 or not row.get("cycle_key"):
        return "missing_verified_success_receipts"
    if not isinstance(receipts,list) or len(receipts)!=2:
        return "missing_verified_success_receipts"
    try:
        if not set(receipts[0].get("reasons",[])) & set(receipts[1].get("reasons",[])) & ALLOWED_DIRECT_REASONS:
            return "verified_no_direct_reason"
        cycles=streak(row,"success_receipts",2,1,SUCCESS,True,daily=True)
        if not cycles:
            return "missing_verified_success_receipts"
        host=row["domain"]
        allowed=[]
        for c in cycles:
            # In production persist supplies the current checked-in policy.
            # Injected unit callbacks may rely on the trusted plan receipt.
            known_seeds=set((c.get("research") or {}).get("seeds",[])) if seeds is None else seeds
            known_traffic={host} if traffic is None else traffic
            allowed.append(reason_set(host,c,row["source"],known_seeds,known_traffic))
        if not allowed[0]&allowed[1]:
            return "verified_no_direct_reason"
    except (KeyError,TypeError,ValueError,AttributeError,IndexError):
        return "missing_verified_success_receipts"
    return None

def reclassify_legacy(row, *, seeds=None, traffic=None):
    # validate() intentionally accepts historic schema 1/2 rows. Only a
    # trusted subsequent update changes their status, never a read/dry-run.
    if row["quarantine_status"] in ("promoted","excluded","evicted"):
        return False
    before=dict(row)
    if row["quarantine_status"]=="ready_for_promotion" and row.get("cycle_key"):
        reason=promotion_eligibility(row,seeds=seeds,traffic=traffic)
        if reason:
            row.update(quarantine_status="active",eligibility_reason=reason)
    if not published(row):
        # Keep historical false flags byte-for-byte: only a queued legacy
        # candidate needs migration. False never authorizes registration.
        if row.get("registration_pending") is True:
            row.pop("registration_pending")
            row["candidate_registration_pending"]=True
        if row["quarantine_status"]=="ready_for_unregistered_exclusion":
            if row.get("last_status")=="UNREGISTERED" and (row.get("registration") or {}).get("status")=="unregistered":
                row.update(quarantine_status="evicted",eligibility_reason="unregistered_candidate",
                           candidate_registration_pending=False)
            else:
                row.update(quarantine_status="quarantined",candidate_registration_pending=row["consecutive_failure_cycles"]>=3)
            row.pop("registration_retry",None)
    return before!=row

def empty():
    return {"schema_version":1,"domains":{}}

def validate(state):
    from weekly_vpn_daily_budget import validate as validate_daily_budget
    validate_daily_budget(state)
    if state.get("schema_version") not in (1,2) or not isinstance(state.get("domains"),dict):
        raise ValueError("invalid quarantine schema")
    if len(state["domains"])>20000:
        raise ValueError("quarantine state size limit")
    lock=state.get("daily_plan")
    if lock is not None:
        if not isinstance(lock,dict) or not isinstance(lock.get("candidates"),list):
            raise ValueError("invalid daily plan lock")
        date.fromisoformat(lock["cycle_key"])
        names=lock["candidates"]
        if (len(names)>DAILY_CANDIDATE_CAP or len(names)!=len(set(names))
                or any(not valid_host(h) or compacted(h) for h in names)):
            raise ValueError("invalid daily candidate membership")
    for key in ("scheduler_seen","vpn_pending"):
        meta=state.get(key,{})
        if not isinstance(meta,dict) or len(meta)>SEEN_CAP:
            raise ValueError("invalid scheduler state")
        for h,v in meta.items():
            if not valid_host(h) or compacted(h):
                raise ValueError("invalid scheduler host")
            if key=="vpn_pending":
                if not isinstance(v,dict) or set(v)!={"cohort","type","since"} or v["cohort"] not in set(SOURCE)|{RECOVERY_COHORT} or v["type"] not in ("full","domain"):
                    raise ValueError("invalid pending VPN target")
                v=v["since"]
            if not isinstance(v,str) or date.fromisoformat(v).isoformat()!=v:
                raise ValueError("invalid scheduler date")
    first_pending=state.get("scheduler_first_observation",{})
    if not isinstance(first_pending,dict) or len(first_pending)>SEEN_CAP:
        raise ValueError("invalid scheduler provenance")
    for h,meta in first_pending.items():
        if (h not in state.get("scheduler_seen",{}) or not isinstance(meta,dict)
                or set(meta)!={"first_seen_at","first_source","first_seen_quality"}
                or meta["first_seen_quality"] not in ("observed","retained_only")
                or not isinstance(meta["first_source"],str)):
            raise ValueError("invalid pending first observation")
        utc_time(meta["first_seen_at"])
    for host,row in state["domains"].items():
        validate_backoff(row)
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
        if "consecutive_prohibited_cycles" in row and (type(row["consecutive_prohibited_cycles"]) is not int or not 0<=row["consecutive_prohibited_cycles"]<=10000):
            raise ValueError("invalid prohibited streak")
        if "prohibited_receipts" in row and (not isinstance(row["prohibited_receipts"],list) or len(row["prohibited_receipts"])>3):
            raise ValueError("invalid prohibited history")
        validate_parking(row, verified_cycle)
        if "registration_retry" in row:
            retry_date(row["registration_retry"])
            if not row.get("cycle_key") or row["quarantine_status"]!="quarantined" or row["consecutive_failure_cycles"]<3:
                raise ValueError("registration retry hint outside daily negative streak")
        date.fromisoformat(row.get("cycle_key") or row["last_week_key"])
        datetime.fromisoformat(row["last_checked_at"].replace("Z","+00:00"))
    archive=state.get("retirement_archive",{})
    promotions=state.get("promotion_archive",{})
    if (not isinstance(archive,dict) or not isinstance(promotions,dict)
            or len(archive)+len(promotions)+len(state["domains"])>20000):
        raise ValueError("invalid retirement archive")
    for oid,row in archive.items():
        if (not isinstance(row,dict) or row.get("retirement_operation_id")!=oid or not SHA.fullmatch(oid)
                or row.get("quarantine_status")!="excluded" or row.get("parking_shadow_only") is not False
                or row.get("domain") not in state["domains"] or state["domains"][row["domain"]].get("retirement_operation_id")==oid
                or oid not in state.get("recovery_applied",{})):
            raise ValueError("invalid archived retirement")
        validate_parking(row,verified_cycle)
    for h,row in promotions.items():
        if (not isinstance(row,dict) or row.get("domain")!=h or h not in state["domains"]
                or not valid_host(h) or compacted(h) or row.get("quarantine_status")!="promoted"
                or row.get("rule_type")!="full:" or not OID.fullmatch(str(row.get("applied_commit","")))
                or state["domains"][h].get("quarantine_status")=="promoted"):
            raise ValueError("invalid archived ordinary promotion")
        utc_time(row["applied_at"])
    validate_recovery(state)
    return state

def utc_time(value):
    dt=datetime.fromisoformat(value.replace("Z","+00:00"))
    if dt.tzinfo is None:
        raise ValueError("timezone required")
    return dt.astimezone(timezone.utc)

def first_observation(row, *, research=None, checked_at=None, source=None):
    """Earliest independently retained timestamp; legacy history is left-censored.

    Only inspect known receipt fields, never dates inside arbitrary evidence.
    An old source label is taken from its containing historical row, not a
    later discovery feed. An exact first observation survives streak resets.
    """
    candidates=[]
    fallback=(row or {}).get("first_source") or (row or {}).get("source") or source
    def add(stamp, label, quality):
        if not isinstance(stamp,str):
            return
        try:
            dt=utc_time(stamp)
        except (ValueError,TypeError,AttributeError):
            return
        candidates.append((dt,quality,label or fallback))
    def history(item):
        if not isinstance(item,dict):
            return
        label=item.get("source")
        add(item.get("first_seen_at"),item.get("first_source"),item.get("first_seen_quality","retained_only"))
        add(item.get("last_checked_at"),label,"retained_only")
        for key in ("success_receipts","failure_receipts","prohibited_receipts","parking_receipts","last_cycle_evidence"):
            records=item.get(key,[])
            if isinstance(records,dict):
                records=[records]
            for receipt in records if isinstance(records,list) else []:
                if isinstance(receipt,dict):
                    add(receipt.get("checked_at"),label,"retained_only")
        for key in ("legacy_weekly","previous_daily_cycle"):
            child=item.get(key)
            if isinstance(child,dict):
                # These are bounded snapshots, not arbitrary recursive evidence.
                label=child.get("source")
                add(child.get("first_seen_at"),child.get("first_source"),child.get("first_seen_quality","retained_only"))
                add(child.get("last_checked_at"),label,"retained_only")
                for receipts in ("success_receipts","failure_receipts","prohibited_receipts","parking_receipts"):
                    for receipt in child.get(receipts,[]) or []:
                        if isinstance(receipt,dict):
                            add(receipt.get("checked_at"),label,"retained_only")
    history(row)
    if isinstance(research,dict):
        add(research.get("first_seen_at"),research.get("first_source"),research.get("first_seen_quality","retained_only"))
    if checked_at is not None:
        add(checked_at,source,"observed" if not row else "retained_only")
    if not candidates:
        return {}
    dt,quality,label=min(candidates,key=lambda x:(x[0],x[1]!="observed",x[2] is None,str(x[2])))
    return dict(first_seen_at=dt.isoformat(),first_source=label,first_seen_quality=quality)


def baseline(row):
    # Do not award daily credit from old weekly receipts; retain them as
    # historical data. Snapshot only one previous credited cycle.
    if not row or not row.get("cycle_key"):
        return {}
    keys=("cycle_key","last_checked_at","source","rule_type","consecutive_success_cycles",
          "consecutive_failure_cycles","success_receipts","failure_receipts",
          "published_rule","prohibited_receipts","consecutive_prohibited_cycles","parking_receipts",
          "last_status","vpn_failure_kind","vpn_stability","next_check_after","vpn_suspended")
    return {k:row[k] for k in keys if k in row}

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
    if missing and (not report.get('cycle_key') or any(r['cohort'] not in set(SOURCE)|{RECOVERY_COHORT} for r in missing)):
        raise ValueError('invalid omitted daily targets')
    if (report.get("schema_version")!=2 or not weekly_report(report)
            or report.get("errors") or report.get("skipped")
            or type(report.get("targets")) is not int
            or report.get("utls_complete")!=(report["targets"]-len(missing))
            or not re.fullmatch(r"[0-9]+",str(report.get("source_run","")))):
        raise ValueError("incomplete or non-scheduled uTLS evidence")
    daily=bool(report.get("cycle_key"))
    if not daily and any(r.get("cycle_key") for r in state["domains"].values()):
        raise ValueError("legacy report cannot update daily state")
    week=date.fromisoformat(report["cycle_key"] if daily else report["week_key"])
    if not daily and week.weekday()!=0:
        raise ValueError("week key must be Monday")
    run=str(report["source_run"])
    rows=report["rows"]
    if len(rows)+len(missing)!=report["targets"] or len({r["host"] for r in rows})!=len(rows):
        raise ValueError("report partition mismatch")
    out=json.loads(json.dumps(state))
    if daily:
        candidates=sorted(r["host"] for r in rows+missing if r.get("cohort")!="weekly_unknown")
        if len(candidates)>DAILY_CANDIDATE_CAP or len(rows)+len(missing)>DAILY_PLAN_CAP:
            raise ValueError("daily evidence exceeds plan cap")
        lock=out.get("daily_plan",{})
        if lock.get("cycle_key")==week.isoformat():
            if not set(candidates)<=set(lock["candidates"]):
                raise ValueError("same-day report expands candidate membership")
        elif lock and date.fromisoformat(lock["cycle_key"])>week:
            raise ValueError("stale daily report")
        else:
            out["daily_plan"]=dict(cycle_key=week.isoformat(),candidates=candidates)
        out["schema_version"]=2
        pending=out.get("vpn_pending",{})
        for row in missing:
            pending.setdefault(row["host"],dict(cohort=row["cohort"],type=row["type"],since=week.isoformat()))
        if pending or "vpn_pending" in out:
            out["vpn_pending"]=pending
        if "scheduler_seen" in report:
            seen=report["scheduler_seen"]
            if not isinstance(seen,dict):
                raise ValueError("invalid scheduler seen map")
            out["scheduler_seen"]=seen
        if "scheduler_first_observation" in report:
            out["scheduler_first_observation"]=report["scheduler_first_observation"]
    # An outstanding omitted target remains protected until its next
    # observation actually earns credit (including the 20-hour gate).
    pending=out.get("vpn_pending",{}) if daily else {}
    changed=[]
    credited=False
    if sum(r.get("cohort")==RECOVERY_COHORT for r in rows+missing)>RECOVERY_CAP:
        raise ValueError("recovery target cap exceeded")
    if sum(r.get("cohort")==MONITOR_COHORT for r in rows+missing)>MONITOR_CAP:
        raise ValueError("published monitor target cap exceeded")
    if any(r.get("cohort") in {RECOVERY_COHORT,MONITOR_COHORT} for r in rows):
        if retirement_registry is None:
            raise ValueError("recovery requires checked-in registry")
        from retired_domains import validate as validate_registry
        validate_registry(retirement_registry)
    # Reclassify before processing a fresh day's observations, so an already
    # confirmed unpublished absence cannot be accidentally resurrected by a
    # legacy plan. No mutation of the caller's State or read-only validation.
    if daily and state.get("daily_plan",{}).get("cycle_key")!=week.isoformat():
        for host,row in out["domains"].items():
            if host not in missing_hosts and host not in pending and reclassify_legacy(row,seeds=seeds,traffic=traffic):
                changed.append(host)
    for r in rows:
        host=r["host"]
        if r.get("cohort")==RECOVERY_COHORT:
            if record_recovery(out,retirement_registry,report,r,seeds=seeds,traffic=traffic):
                pending.pop(host,None)
                changed.append(host)
            continue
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
        checked=utc_time(r["last_checked_at"])
        prior=out["domains"].get(host)
        origin=prior
        source=SOURCE[r["cohort"]]
        is_published=source=="unknown_rotation" or r.get("published_rule") is True
        if source==MONITOR_COHORT:
            if (not daily or report.get("event")!="schedule" or report.get("evidence_contract")!=EVIDENCE_VERSION
                    or not SHA.fullmatch(str(report.get("plan_sha256",""))) or r.get("published_rule") is not True
                    or r.get("rule_type")!="full" or checked.date()!=week):
                raise ValueError("invalid published parking monitor evidence")
            if prior and prior.get("quarantine_status")=="excluded":
                if not archive_restored(out,host,retirement_registry,week.isoformat()):
                    raise ValueError("monitor cannot reopen unrecovered exclusion")
                prior=None
            elif prior and prior.get("quarantine_status")=="promoted":
                if not archive_promoted(out,host,week.isoformat()):
                    raise ValueError("monitor cannot reopen unapplied promotion")
                prior=None
            elif prior and prior.get("source")!=MONITOR_COHORT:
                raise ValueError("monitor cannot overwrite other evidence history")
        if prior and (prior["quarantine_status"] in ("promoted","excluded")
                      or (prior["quarantine_status"]=="evicted" and not is_published)):
            continue
        if daily:
            early=False
            if checked.date()!=week:
                raise ValueError("observation outside UTC cycle")
            previous=baseline(prior)
            if previous:
                last=utc_time(previous["last_checked_at"])
                prior_day=date.fromisoformat(previous["cycle_key"])
                if checked<=last or week<prior_day:
                    continue
                if week==prior_day:
                    previous=prior.get("previous_daily_cycle",{})
                elif checked-last<timedelta(hours=20):
                    continue
            interval=9 if is_published else 1
            continuous=bool(previous and previous["source"]==source and published(previous)==is_published and previous["rule_type"]==r["rule_type"]+":"
                            and week-date.fromisoformat(previous["cycle_key"])==timedelta(days=interval)
                            and checked-utc_time(previous["last_checked_at"])>=timedelta(hours=20))
            good=previous["consecutive_success_cycles"] if continuous else 0
            bad=previous["consecutive_failure_cycles"] if continuous else 0
        else:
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
            interval=63 if is_published else 7
            continuous=bool(prior and prior["source"]==source and published(prior)==is_published and prior["rule_type"]==r["rule_type"]+":"
                            and week-date.fromisoformat(prior["last_week_key"])==timedelta(days=interval))
            good=prior["consecutive_success_cycles"] if continuous else 0
            bad=prior["consecutive_failure_cycles"] if continuous else 0
        if not daily:
            previous=prior
        if len(values)>1 or values & PROHIBITED or r.get("contradictory") is True:
            good=bad=0
            status="quarantined"
            verdict=next((v for v in ("PARKED","HTTPS_INVALID","HTTP_ONLY","HTTPS_DOWNGRADE","GEO_OR_WAF_BLOCKED") if v in values),"UNKNOWN")
        elif values<=SUCCESS and len(values)==1:
            good+=1;bad=0
            status="active"
            verdict=next(iter(values))
        elif values<=FAILURE and len(values)==1:
            good=0;bad+=1;status="quarantined";verdict=next(iter(values))
        else:
            good=bad=0;status="quarantined";verdict="UNKNOWN"
        row=dict(domain=host,rule_type=r["rule_type"]+":",source=source,
                 consecutive_success_cycles=good,consecutive_failure_cycles=bad,
                 last_run_id=run,last_status=verdict,
                 last_asns=asns,last_checked_at=checked.isoformat(),quarantine_status=status)
        # Queue provenance must not hide an earlier scheduler observation.
        research=(report.get("research_queue",{}).get(host) or state.get("research_queue",{}).get(host) or r.get("research"))
        meta=first_observation(origin,research=research,checked_at=checked.isoformat(),source=source)
        for pending_origin in (state.get("scheduler_first_observation",{}).get(host),out.get("scheduler_first_observation",{}).get(host)):
            meta=first_observation(meta,research=pending_origin,source=source)
        row.update(meta)
        if r.get("published_rule") is True:
            row["published_rule"]=True
        # New stage-3 receipts preserve bounded evidence across cycles.
        # Old counters alone cannot authorize automatic changes.
        if daily:
            row.update(cycle_key=week.isoformat(),previous_daily_cycle=previous)
            if prior and "legacy_weekly" in prior:
                row["legacy_weekly"]=prior["legacy_weekly"]
            elif prior and not prior.get("cycle_key"):
                row["legacy_weekly"]=prior
        else:
            row["last_week_key"]=week.isoformat()
        if early:
            row["early_rehearsal"]=True
        if source=="unknown_rotation" and values in ({"PARKED"},{"HTTP_ONLY"}) and not r.get("contradictory"):
            row["manual_removal_review"]=True
        proof=r.get("cycle_evidence") or {}
        if daily and not r.get("contradictory") and len(values)==1:
            backoff(row,previous,week,proof,published=is_published)
        cycle=dict(run_id=run,source_sha=report.get("source_sha"),
                   verdict=verdict,asns=proof,reasons=r.get("direct_reasons",[]),
                   early_rehearsal=early,
                   research=r.get("research"),core_snapshot=r.get("core_snapshot"))
        if (daily and report.get("event")=="schedule" and r.get("cohort")=="weekly_hold"
                and r.get("manual_hold") is True and not is_published
                and report.get("evidence_contract")==EVIDENCE_VERSION
                and SHA.fullmatch(str(report.get("plan_sha256","")))):
            cycle.update(manual_hold=True,reasons=[])
        if daily:
            cycle.update(cycle_key=week.isoformat(),checked_at=checked.isoformat())
        else:
            cycle["week_key"]=week.isoformat()
        # Keep a bounded diagnostic history even across a reset of the
        # eligibility streak. Same-day replacement uses the previous snapshot.
        history=(previous or {}).get("prohibited_receipts",[]) if daily else (prior or {}).get("prohibited_receipts",[])
        if daily and prior and prior.get("cycle_key")!=week.isoformat():
            history=prior.get("prohibited_receipts",history)
        prohibited=bool(values & PROHIBITED)
        row["consecutive_prohibited_cycles"]=(previous.get("consecutive_prohibited_cycles",0) if continuous and previous else 0)+1 if prohibited else 0
        if history or prohibited:
            row["prohibited_receipts"]=(history+([cycle] if prohibited else []))[-3:]
        if good:
            receipts=previous.get("success_receipts",[]) if continuous and previous else []
            row["success_receipts"]=(receipts+[cycle])[-2:]
            if good>=2 and not is_published:
                reason=promotion_eligibility(row,seeds=seeds,traffic=traffic)
                if reason is None:
                    row["quarantine_status"]="ready_for_promotion"
                else:
                    row["eligibility_reason"]=reason
        elif not bad and not prohibited:
            row["last_cycle_evidence"]=cycle
        if bad:
            receipts=previous.get("failure_receipts",[]) if continuous and previous else []
            row["failure_receipts"]=(receipts+[cycle])[-(4 if daily and is_published else 3):]
        update_parking(row, previous, cycle, eligible=(daily and report.get("event")=="schedule" and is_published and not early
                       and values=={"PARKED"} and not r.get("contradictory")
                       and type(report.get("evidence_contract")) is int and report["evidence_contract"]==EVIDENCE_VERSION
                       and bool(SHA.fullmatch(str(report.get("plan_sha256",""))))),
                       continuous=continuous, verify=verified_cycle)
        out["domains"][host]=row
        pending.pop(host,None)
        credited=True
        if host not in changed:
            changed.append(host)
        if bad>=3 and source!=MONITOR_COHORT:
            # Three 9-day samples span only 18 days; require a fourth
            # confirmation at >=27 elapsed days for archive exclusions.
            if not daily or not is_published or (bad>=4 and len(row["failure_receipts"])==4
                    and checked-utc_time(row["failure_receipts"][0]["checked_at"])>=timedelta(days=27)):
                row[registration_key(row)]=True
                # Carry only a scheduling hint across the same negative streak.
                # Do not carry a registry result into a new evidence cycle.
                if (daily and prior and prior.get("registration_retry") is not None
                        and prior.get("source")==source and prior.get("rule_type")==row["rule_type"]
                        and prior.get("last_status")==verdict
                        and (continuous or prior.get("cycle_key")==week.isoformat())):
                    row["registration_retry"]=prior["registration_retry"]
    if credited:
        for host,row in out["domains"].items():
            if host not in missing_hosts and host not in pending and reclassify_legacy(row,seeds=seeds,traffic=traffic) and host not in changed:
                changed.append(host)
    # One real weekly update can drain at most 40 due registrations. Never
    # process backlog on a same-week rerun. Archived published UNKNOWN has
    # priority; additional candidate checks remain durable until next week.
    due=sorted((h for h,r in out["domains"].items()
                if h not in missing_hosts and h not in pending and (not daily or r.get("cycle_key")) and r.get(registration_key(r)) is True and
                r["consecutive_failure_cycles"]>=3 and r["quarantine_status"]=="quarantined"
                and (not daily or registration_due(r,week))),
               key=lambda h:(not published(out["domains"][h]),
                             (out["domains"][h].get("cycle_key") or out["domains"][h].get("last_week_key")),h))[:40] if credited and (not daily or out.get("last_registration_cycle")!=week.isoformat()) else []
    def record_registration(host,result):
        row=out["domains"][host]
        # Unsubmitted roots remain queued; budget exhaustion is not evidence.
        if result.get("reason")=="batch_budget_exhausted":
            return
        row["registration"]=result
        row["registration_checked_cycle" if daily else "registration_checked_week"]=week.isoformat()
        row[registration_key(row)]=False
        row.pop("registration_retry",None)
        if daily and result.get("status") in REGISTRATION_RETRY_DAYS:
            status=result["status"]
            row["registration_retry"]=dict(status=status,checked_cycle=week.isoformat(),
                next_cycle=(week+timedelta(days=REGISTRATION_RETRY_DAYS[status])).isoformat())
        if result.get("status")=="unregistered":
            row["last_status"]="UNREGISTERED"
            if published(row):
                # A registry result for an eTLD+1 is not authorization to
                # remove a published child rule. A delayed check also
                # cannot turn an old VPN cycle into a fresh exclusion.
                if result.get("registrable_domain")!=host:
                    row.update(eligibility_reason="unregistered_parent_scope",manual_removal_review=True)
                elif row.get("cycle_key" if daily else "last_week_key")!=week.isoformat():
                    row["eligibility_reason"]="registration_requires_fresh_cycle"
                else:
                    row["quarantine_status"]="ready_for_unregistered_exclusion"
            else:
                row.update(quarantine_status="evicted",eligibility_reason="unregistered_candidate")
        if host not in changed:
            changed.append(host)
    deadline=clock()+budget
    if registration_batch is not None:
        if due and deadline-clock()>=REGISTRATION_DOMAIN_TIMEOUT+2:
            if daily:
                out["last_registration_cycle"]=week.isoformat()
            results=registration_batch(due,budget=max(0,deadline-clock()))
            for host in due:
                if host in results:
                    record_registration(host,results[host])
    else:
        # Compatibility for injected per-host callbacks and historical tests.
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for start in range(0,len(due),workers):
                if deadline-clock()<REGISTRATION_DOMAIN_TIMEOUT+2:
                    break
                if daily:
                    out["last_registration_cycle"]=week.isoformat()
                wave=due[start:start+workers]
                for host,result in zip(wave,pool.map(registration,wave)):
                    record_registration(host,result)
    # Spend only unused registration budget, never starve unregistered checks.
    # Scope is current-day only and only exact Full rules can qualify.
    if daily and parking_scope_batch is not None and report.get("event")=="schedule" and deadline-clock()>=REGISTRATION_DOMAIN_TIMEOUT+2:
        scope_hosts=sorted(h for h,row in out["domains"].items() if
            h not in missing_hosts and h not in pending and row.get("quarantine_status")=="ready_for_parked_exclusion" and row.get("rule_type")=="full:"
            and row.get("cycle_key")==week.isoformat() and row.get("last_run_id")==run
            and not row.get("parking_scope"))[:10]
        if scope_hosts:
            results=parking_scope_batch(scope_hosts,budget=max(0,deadline-clock()))
            for h in scope_hosts:
                if h not in results:
                    continue
                row=out["domains"][h]
                row["parking_scope"]=dict(cycle_key=week.isoformat(),run_id=run,registration=results[h])
                if not valid_scope(row):
                    row.pop("parking_scope")
                elif h not in changed:
                    changed.append(h)
    if (changed or (daily and out.get("daily_plan")!=state.get("daily_plan"))) and ("research_queue" in report or "research_queue" in out):
        queue=report.get("research_queue",out.get("research_queue",{}))
        if not isinstance(queue,dict) or len(queue)>2000 or any(not valid_host(h) or compacted(h) for h in queue):
            raise ValueError("invalid durable research queue")
        out["research_queue"]={h:m for h,m in queue.items() if out["domains"].get(h,{}).get("quarantine_status")!="evicted"}
    if credited:
        for host,row in out["domains"].items():
            if "first_seen_at" not in row:
                row.update(first_observation(row,research=out.get("research_queue",{}).get(host)))
    if "scheduler_first_observation" in out:
        out["scheduler_first_observation"]={h:m for h,m in out["scheduler_first_observation"].items() if h not in out["domains"]}
    if daily and changed:
        out["schema_version"]=2
    validate(out)
    return out,changed

def report_text(state,changed):
    lines=["# Daily domain verification quarantine","",
           "Evidence only — no routing rules or exclusions have been changed.","",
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
        lines.insert(5,"| — | — | No new cycles (idempotent) | — | — | — |")
    return "\n".join(lines)+"\n"
