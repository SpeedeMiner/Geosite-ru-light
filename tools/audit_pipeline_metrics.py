#!/usr/bin/env python3
"""Read-only audit of discovery/verification effectiveness.

Inputs are exact same-cycle reports and optional independent cohorts, reviews,
coverage snapshots and Actions metadata. Missing observations are never zeros.
See docs/audit/p1-4-metrics-schema3-benchmark.md for the denominator contract.
"""
import argparse
from datetime import datetime, timedelta, timezone
import json
import math
from pathlib import Path
from statistics import median

from domain_verification_codec import read_state
from domain_verification_state import first_observation
from pipeline_telemetry import FIELDS, REQUESTS, NOT, combine

NAMES=("Unique discovery yield","Useful discovery yield","Discovery-to-promotion conversion",
       "Time-to-discovery","Time-to-promotion","Parking precision","False retirement rate",
       "False promotion rate","Verification cost","Useful domains per runner-minute",
       "Requests per verified domain","VPN verification yield","Cache hit rate","Queue age",
       "Repeated work ratio","Automation coverage","Coverage gain")


def count(x):
    return type(x) is int and x>=0


def metric(value=None, *, reason=None, **details):
    return dict(status="measured" if value is not None else NOT,
                value=value, **({"reason":reason or "missing evidence or zero denominator"} if value is None else {}),
                **details)


def ratio(n,d,**details):
    return metric(n/d if count(n) and count(d) and d>0 else None,
                  numerator=n if count(n) else None,denominator=d if count(d) else None,**details)


def wilson(success,total,z=1.959963984540054):
    if not count(success) or not count(total) or success>total or total==0:
        return None
    p=success/total
    a=1+z*z/total
    center=(p+z*z/(2*total))/a
    half=z*math.sqrt(p*(1-p)/total+z*z/(4*total*total))/a
    return [max(0.,center-half),min(1.,center+half)]


def percentile(values,q):
    if not values:
        return None
    xs=sorted(values)
    position=(len(xs)-1)*q
    i=int(position)
    return xs[i]+(xs[min(i+1,len(xs)-1)]-xs[i])*(position-i)


def distribution(values, *, missing=0, **details):
    values=list(values)
    if any(not isinstance(x,(int,float)) or isinstance(x,bool) or not math.isfinite(x) or x<0 for x in values):
        raise ValueError("invalid nonnegative observation")
    return metric(dict(p50=median(values),p95=percentile(values,.95),max=max(values)) if values else None,
                  n=len(values),missing=missing,**details)


def instant(value):
    if not isinstance(value,str):
        return None
    try:
        dt=datetime.fromisoformat(value.replace("Z","+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo is not None else None
    except ValueError:
        return None


def cohort_metrics(cohort,state,as_of,horizon):
    """Fixed-horizon inception cohort; exclude all not-yet-mature members.

    Event-only latency is reported conditionally, not as an uncensored
    estimate. A retained-only first observation is not an inception date.
    """
    if cohort is None:
        return {k:metric(reason="complete inception cohort not supplied") for k in NAMES[1:5]}
    if not isinstance(cohort,list):
        raise ValueError("cohort must be a list")
    seen=set()
    eligible=promoted=useful=censored=unknown_first=0
    publication_missing=promotion_missing=mature_promotion_missing=0
    detection=[]; latency=[]
    for item in cohort:
        h=item["host"]
        if h in seen:
            raise ValueError("duplicate cohort host")
        seen.add(h)
        row=state["domains"].get(h,{})
        archived=state.get("promotion_archive",{}).get(h,{})
        first=instant(item.get("first_seen_at"))
        if first is None or item.get("first_seen_quality")!="observed" or first>as_of:
            unknown_first+=1
            continue
        publication=instant(item.get("published_at"))
        if publication is not None and publication<=first:
            detection.append((first-publication).total_seconds()/86400)
        else:
            publication_missing+=1
        # A dry-run proposal never has applied_commit in durable State.
        candidates=[instant(r.get("applied_at")) for r in (row,archived)
                    if r.get("quarantine_status")=="promoted" and r.get("applied_commit")]
        valid=[t for t in candidates if t is not None and first<=t<=as_of]
        applied=min(valid) if valid else None
        if applied is not None:
            latency.append((applied-first).total_seconds()/86400)
        elif candidates:
            promotion_missing+=1
        if as_of-first < horizon:
            censored+=1
            continue
        eligible+=1
        if candidates and applied is None:
            mature_promotion_missing+=1
        if applied is not None and applied-first<=horizon:
            promoted+=1
        # Explicit timestamped independent useful decision, or applied promotion.
        useful_at=instant(item.get("useful_at"))
        if (applied is not None and applied-first<=horizon) or (useful_at is not None and first<=useful_at<=min(first+horizon,as_of)):
            useful+=1
    details=dict(cohort_size=len(cohort),right_censored=censored,unknown_first_seen=unknown_first,
                 horizon_days=horizon.days)
    # An applied operation with missing/invalid time cannot be counted as
    # either a success within the horizon or a known failure to convert.
    incomplete=dict(details,mature_missing_applied_at=mature_promotion_missing)
    useful_metric=ratio(useful,eligible,**incomplete) if not mature_promotion_missing else metric(reason="mature applied operation time missing",**incomplete)
    conversion_metric=ratio(promoted,eligible,**incomplete) if not mature_promotion_missing else metric(reason="mature applied operation time missing",**incomplete)
    return {"Useful discovery yield":useful_metric,
            "Discovery-to-promotion conversion":conversion_metric,
            "Time-to-discovery":distribution(detection,missing=publication_missing+unknown_first,unit="days",
                scope="only independently dated publications",cohort_size=len(cohort)),
            "Time-to-promotion":distribution(latency,missing=promotion_missing+unknown_first,unit="days",
                scope="conditional on observed applied promotion",not_observed=len(cohort)-len(latency),**details)}


def parking_calibration(fixture):
    from weekly_vpn_classify import reason_code
    tp=fp=fn=tn=0
    ids=set()
    for case in fixture["cases"]:
        if case["id"] in ids:
            raise ValueError("duplicate calibration id")
        ids.add(case["id"])
        expected=case["expected"]=="confirmed_parked"
        predicted=reason_code(case["evidence"],**case["context"])=="confirmed_parked"
        if expected and predicted: tp+=1
        elif predicted: fp+=1
        elif expected: fn+=1
        else: tn+=1
    return ratio(tp,tp+fp,ci95_wilson=wilson(tp,tp+fp),tp=tp,fp=fp,fn=fn,tn=tn,
                 recall=tp/(tp+fn) if tp+fn else None,scope="fixed calibration; not live precision")


def error_rate(reviews,kind):
    if reviews is None:
        return metric(reason="independent follow-up labels missing")
    rows=[r for r in reviews if r["kind"]==kind]
    ids=[r["operation_id"] for r in rows]
    if len(ids)!=len(set(ids)) or any(r.get("judgment") not in {"correct","false","unresolved"} for r in rows):
        raise ValueError("invalid operation review cohort")
    errors=sum(r["judgment"]=="false" for r in rows)
    judged=sum(r["judgment"] in {"false","correct"} for r in rows)
    return ratio(errors,judged,unresolved=len(rows)-judged,cohort_size=len(rows),scope="independently adjudicated applied operations")


def runner_minutes(actions):
    if not isinstance(actions,dict) or not isinstance(actions.get("jobs"),list):
        return None
    # Require a complete pagination/export, explicitly scoped to verification jobs.
    jobs=actions["jobs"]
    if actions.get("complete") is not True:
        if actions.get("total_count")!=len(jobs):
            return None
        names=("corporate-audit","weekly-vpn-plan","weekly-vpn-reserve","weekly-vpn-kit","weekly-vpn-measure","weekly-vpn-collect","weekly-vpn-quarantine","auto-promotion")
        jobs=[j for j in jobs if any(j.get("name","")==n or j.get("name","").startswith(n+" (") for n in names)]
    if not jobs or len({j["id"] for j in jobs})!=len(jobs):
        return None
    total=0.
    for j in jobs:
        if j.get("conclusion")=="skipped":
            continue
        start=instant(j.get("started_at")); end=instant(j.get("completed_at"))
        if start is None or end is None or end<start:
            return None
        total+=(end-start).total_seconds()/60
    return total


def evaluate(state, *, plan=None, discovery=None, vpn=None, quarantine=None, promotion=None,
             actions=None, calibration=None, cohort=None, reviews=None, coverage=None,
             as_of, horizon_days=30):
    if horizon_days<1 or as_of.tzinfo is None:
        raise ValueError("positive horizon and timezone required")
    out={k:metric() for k in NAMES}
    d=discovery or {}; p=plan or {}; v=vpn or {}
    out[NAMES[0]]=ratio(d.get("unique_eligible_candidates") if d.get("collection_state")=="complete" else None,d.get("candidate_observations") if d.get("collection_state")=="complete" else None,
                        scope="normalized discovery observations before policy/deduplication")
    identities=[{str(x[k]) for x in (d,p,v,quarantine or {}) if x.get(k) is not None} for k in ("source_run","source_sha","source_attempt")]
    if any(len(i)>1 for i in identities):
        raise ValueError("mixed cycle artifacts")
    out.update(cohort_metrics(cohort if cohort is not None else p.get("discovery_cohort"),state,as_of,timedelta(days=horizon_days)))
    if calibration is not None:
        out["Parking precision"]=parking_calibration(calibration)
    out["False retirement rate"]=error_rate(reviews,"retirement")
    out["False promotion rate"]=error_rate(reviews,"promotion")
    rows=v.get("rows")
    verified=useful=None
    vpn_complete=(isinstance(rows,list) and v.get("status")=="complete" and v.get("errors")==[]
                  and v.get("incomplete_shards")==[] and count(v.get("targets"))
                  and len(rows)==v["targets"] and len({r["host"] for r in rows})==len(rows))
    if vpn_complete:
        verified=sum(r.get("utls_complete") is True for r in rows)
        useful=sum(r.get("utls_complete") is True and r.get("contradictory") is False
                   and r.get("published_rule") is False and bool(r.get("direct_reasons")) for r in rows)
    mins=runner_minutes(actions)
    out["Verification cost"]=metric(mins/verified if mins is not None and verified else None,
                                    unit="runner-minutes per verified domain",runner_minutes=mins,verified=verified)
    out["Useful domains per runner-minute"]=metric(useful/mins if useful is not None and mins else None,
                                                   useful=useful,runner_minutes=mins)
    counters=combine([(x or {}).get("operation_counts") for x in (discovery,plan,vpn,quarantine,promotion)])
    # Do not sum only known counters and silently call that the cycle total.
    request_keys=[k for k in REQUESTS if k!="canary"]
    total=sum(counters[k] for k in request_keys) if all(count(counters[k]) for k in request_keys) else None
    out["Requests per verified domain"]=ratio(total,verified,scope="logical attempted operations, not packets")
    out["VPN verification yield"]=ratio(useful,v.get("targets"),verified=verified,
        scope="useful complete consistent unpublished results / planned VPN hosts")
    out["Cache hit rate"]=ratio(counters["cache_hits"],counters["cache_lookups"])
    ages=p.get("deferred_queue_age_days")
    if isinstance(ages,list) and count(p.get("deferred_queue_age_missing")):
        out["Queue age"]=distribution(ages,missing=p["deferred_queue_age_missing"],unit="days",
                                     scope="deferred eligible targets")
    if vpn_complete and count(v.get("repeated_work")) and count(v.get("work_items")) and v["repeated_work"]<=v["work_items"]==verified:
        out["Repeated work ratio"]=ratio(v["repeated_work"],v["work_items"],scope="duplicate same host/cycle verification; not required confirmation")
    # Count domains, not receipts or operations. Every unresolved candidate remains in denominator.
    all_hosts=set(state["domains"])|set(state.get("research_queue",{}))|set(state.get("vpn_pending",{}))|set(state.get("scheduler_seen",{}))
    automated=set(); manual=set()
    for host,row in state["domains"].items():
        status=row.get("quarantine_status")
        if row.get("manual_removal_review"):
            manual.add(host)
        elif (status in {"promoted","excluded"} and row.get("applied_commit")) or status=="evicted":
            automated.add(host)
    for hold in (promotion or {}).get("holds",[]):
        all_hosts.add(hold["host"])
    for proposal in (promotion or {}).get("suffix_proposals",[]):
        for host in proposal.get("full_hosts",[]):
            all_hosts.add(host); manual.add(host)
    automated-=manual
    out["Automation coverage"]=ratio(len(automated),len(all_hosts),manual_review=len(manual),
        unresolved=len(all_hosts-automated-manual),scope="tracked domain snapshot; not lifetime coverage")
    if coverage is not None:
        from routing_assertions import matches
        before=coverage["before"]; after=coverage["after"]; hosts=coverage["hosts"]
        if len(hosts)!=len(set(hosts)):
            raise ValueError("duplicate fixed coverage universe")
        gains=sum(not matches(h,before) and matches(h,after) for h in hosts)
        losses=sum(matches(h,before) and not matches(h,after) for h in hosts)
        out["Coverage gain"]=metric((gains-losses)/len(hosts) if hosts else None,
            gains=gains,losses=losses,denominator=len(hosts),scope="fixed explicit hostname universe; effective suffix/full match")
    return dict(schema_version=1,as_of=as_of.isoformat(),operation_counts=counters,
                metrics=out,authorization=False)


def load_json(path):
    return json.loads(path.read_text()) if path else None


def markdown(report):
    lines=["# Pipeline effectiveness audit","",f"As of {report['as_of']} (UTC); research only, no authorization.",
           "","| Metric | Value | Status |","|---|---|---|"]
    for name,item in report["metrics"].items():
        value=json.dumps(item["value"],sort_keys=True) if item["value"] is not None else "—"
        lines.append(f"| {name} | {value} | {item['status']} |")
    lines+=["","## Denominators, missingness and scope"]
    for name,item in report["metrics"].items():
        extra={k:v for k,v in item.items() if k not in ("value","status")}
        lines.append(f"- **{name}**: "+json.dumps(extra,sort_keys=True))
    lines+=["","## Operation counts",json.dumps(report["operation_counts"],sort_keys=True)]
    return "\n".join(lines)+"\n"


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--state",type=Path,required=True)
    for key in ("plan","discovery","vpn","quarantine","promotion","actions","calibration","cohort","reviews","coverage"):
        p.add_argument("--"+key,type=Path)
    p.add_argument("--as-of",required=True,help="explicit timezone-aware ISO timestamp")
    p.add_argument("--horizon-days",type=int,default=30)
    p.add_argument("--json",type=Path,required=True)
    p.add_argument("--markdown",type=Path,required=True)
    a=p.parse_args()
    args={k:load_json(getattr(a,k)) for k in ("plan","discovery","vpn","quarantine","promotion","actions","calibration","cohort","reviews","coverage")}
    as_of=instant(a.as_of)
    if as_of is None:p.error("--as-of requires a timezone")
    report=evaluate(read_state(a.state.read_bytes()),**args,as_of=as_of,horizon_days=a.horizon_days)
    with a.json.open("x") as f:json.dump(report,f,sort_keys=True,separators=(",",":"));f.write("\n")
    with a.markdown.open("x") as f:f.write(markdown(report))


if __name__=="__main__":
    main()
