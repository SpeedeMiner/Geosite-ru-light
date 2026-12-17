"""Merge trusted research observations into the bounded weekly VPN plan.

The queue is data only; neither a CT co-SAN nor feed membership authorizes RU.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
from datetime import date,timedelta

from weekly_vpn_classify import SUCCESS
from corporate_core import core_snapshot, core_inventory

from build_geosite_srs import parse_dat
from routing_assertions import matches
from weekly_vpn_plan import valid_host, compacted, BATCH_SIZE, RUN_TARGET_CAP, reviewed_weekly_holds
from weekly_run import weekly_report, manual_full
from weekly_vpn_partition import POLICY
from persist_domain_verification import REF, remote_sha, git, load_state, BOT, MESSAGE

from weekly_vpn_scheduler import (SEEN_CAP,PUBLISHED_LIMIT,oldest_dates,schedule_candidates,
                                  prescreen)

MAX_QUEUE=2000
ALLOWED_REASONS={"corporate_san_or_seed","trusted_external_ru_feed","direct_traffic_candidate","ru_asn_ip"}

# Read the authoritative Go arrays; fail closed on unexpected syntax rather
# than silently losing exclusions. Retain both reviewed ACE and U-label names.
from research_exclusions import GO_EXCLUSION_ARRAYS, MANDATORY_BANS, reviewed_exclusions

def excluded_names(root=Path(".")):
    return set(reviewed_exclusions(root.resolve()))

def admission_domains(domains):
    # Only scheduling metadata and the latest receipt's relevant fields.
    # Keep State's complete receipt history local to its independent validator.
    keys = ("last_checked_at", "last_asns", "cycle_key", "last_week_key", "last_status",
            "last_run_id", "quarantine_status", "vpn_suspended", "source", "rule_type",
            "next_check_after", "consecutive_success_cycles")
    def receipt(row):
        if not isinstance(row,dict):
            return {}
        out = {k: row[k] for k in ("run_id", "cycle_key", "week_key", "reasons") if k in row}
        asns=row.get("asns")
        if isinstance(asns,dict) and all(isinstance(x,dict) for x in asns.values()):
            out["asns"] = {a: {k: x[k] for k in ("dns", "tls") if k in x} for a, x in asns.items()}
        return out
    result = {}
    for host, prior in domains.items():
        row = {k: prior[k] for k in keys if k in prior}
        for key in ("failure_receipts", "prohibited_receipts", "success_receipts"):
            if isinstance(prior.get(key),list) and prior[key]:
                row[key] = [receipt(prior[key][-1])]
        if prior.get("last_cycle_evidence"):
            row["last_cycle_evidence"] = receipt(prior["last_cycle_evidence"])
        result[host] = row
    return result


def prior_facts(domains, health=None, *, go_binary=None):
    from discovery_cursor_artifact import native
    request = dict(domains=admission_domains(domains), health=health or {})
    return json.loads(native("vpn-effective-plan", "prior-facts", raw=json.dumps(request).encode(), go_binary=go_binary))


def traffic_candidates(root=Path(".")):
    path=root/"data/auto-direct-traffic-candidates.tsv"
    result={}
    if not path.is_file():
        return result
    for raw in path.read_text().splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        host,rationale=raw.split("\t",1)
        if not valid_host(host) or compacted(host) or len(rationale.strip())<10 or host in result:
            raise ValueError("invalid documented DIRECT traffic candidate")
        result[host]=rationale.strip()
    return result

def read_reviews(path):
    result={}
    for line in path.read_text().splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        host,status,_=line.split("\t",2)
        result[host]=status
    return result

def forbidden(host,categories,reviews,excluded):
    return (not valid_host(host) or compacted(host) or reviews.get(host) in {"hold","reject"}
            or any(host==x or host.endswith("."+x) for x in excluded)
            or any(matches(host,rules) for cat,rules in categories.items() if cat!="RU"))

def snapshot():
    tip=remote_sha(REF)
    if not tip:
        return {"schema_version":1,"domains":{}},None
    git("fetch","--no-tags","origin",REF,remote=True)
    if git("rev-parse","FETCH_HEAD")!=tip:
        raise ValueError("state branch moved")
    if git("show","-s","--format=%ae%n%s",tip)!=BOT+"\n"+MESSAGE:
        raise ValueError("untrusted state tip")
    if git("diff","--name-only",tip+"^",tip)!="data/domain-verification-state.json":
        raise ValueError("unexpected state branch diff")
    return load_state(tip,existing_branch=True),tip

def augment(manifest,categories,reviews,excluded,state,new,*,fresh=False,pilot=False,retirement_registry=None,health=None,manual_holds=(),go_binary=None):
    queue=dict(state.get("research_queue",{}))
    if not isinstance(queue,dict) or len(queue)>MAX_QUEUE:
        raise ValueError("invalid research backlog")
    from build_domain_research_queue import merge_provenance, weak_diagnostic
    for host, metadata in new.items():
        queue[host] = merge_provenance(queue.get(host, {}), metadata)
    # Validated documentation endpoints are diagnostics, not DIRECT reasons.
    # Arbitrary legacy reasonless/CSP-only entries still cannot enter the queue.
    queue = {h: dict(m, reasons=sorted(set(m.get("reasons", [])) & ALLOWED_REASONS))
             for h, m in queue.items()
             if isinstance(m, dict) and (set(m.get("reasons", [])) & ALLOWED_REASONS
                 or ("OFFICIAL_ENDPOINT" in m.get("signals", []) and m.get("official_endpoints"))
                 or weak_diagnostic(m))}
    daily=bool(manifest.get("cycle_key")) and not pilot
    targets={row["host"]:dict(row) for row in manifest["targets"]}
    if daily:
        for row in manifest.get("base_candidates",[]):
            targets.setdefault(row["host"],dict(row))
    archive=set(manifest.get("archive_hosts",[])) if daily else set()
    domains=state["domains"]
    health=health or {}
    pending=state.get("vpn_pending",{}) if daily else {}
    seen=state.get("scheduler_seen",{}) if daily else {}
    ru=categories["RU"]
    cycle_key=manifest.get("cycle_key")
    def terminal(host):
        return domains.get(host,{}).get("quarantine_status") in {"promoted","excluded","evicted"}
    def blocked(host):
        return terminal(host) or forbidden(host,categories,reviews,excluded)
    def covered(host):
        return matches(host,ru)
    exact=set(ru.get("domain",[]))
    suffix=set(ru.get("domain_suffix",[]))
    manual_holds=set(manual_holds)
    manual_context=daily and (manifest.get("event")=="schedule" or
                              (manifest.get("event")=="workflow_dispatch" and manifest.get("full_weekly_run") is True))
    # The independent State streak validator still verifies full receipts;
    # only the resulting cooldown membership crosses the scheduling boundary.
    hold_cooldown=[]
    if manual_context:
        from domain_verification_state import streak
        for h in manual_holds | {h for h,status in reviews.items() if status=="hold"}:
            prior=domains.get(h,{})
            if h in pending or prior.get("last_status") not in SUCCESS:
                continue
            receipts=streak(prior,"success_receipts",2,1,SUCCESS,True,daily=True)
            if (receipts and all(c.get("manual_hold") is True and c.get("reasons")==[] for c in receipts)
                    and 0<=(date.fromisoformat(cycle_key)-date.fromisoformat(prior["cycle_key"])).days<7):
                hold_cooldown.append(h)
    from discovery_cursor_artifact import native
    retired=(retirement_registry or {}).get("domains",{})
    request=dict(categories=categories,reviews=reviews,excluded=sorted(excluded),manual_holds=sorted(manual_holds),
        retired=sorted(h for h,row in retired.items() if row["status"]=="retired"),retirement_names=sorted(retired),
        archive=sorted(archive),targets=targets,queue=queue,domains=admission_domains(domains),pending=pending,health=health,
        hold_cooldown=sorted(hold_cooldown),cycle=cycle_key or "",daily=daily,manual_context=manual_context,pilot=pilot,fresh=fresh)
    admission=json.loads(native("vpn-effective-plan","admit",raw=json.dumps(request).encode(),go_binary=go_binary))
    targets,queue,facts,holds=(admission[k] for k in ("targets","queue","facts","holds"))
    def credited(host):
        return facts.get(host,{}).get("credited",False)
    def direct_reasons(host):
        return set(facts.get(host,{}).get("reasons",[]))
    # Recovery consumes the existing candidate budget, not extra probes.
    recovery=[]
    if daily and manifest.get("event")=="schedule" and retirement_registry is not None:
        from parking_recovery import due_hosts,COHORT
        for h in due_hosts(retirement_registry,state,cycle_key):
            if forbidden(h,categories,reviews,excluded) or covered(h) or h in targets:
                continue
            entry=retirement_registry["domains"][h]
            metadata=new.get(h,{})
            targets[h]=dict(cohort=COHORT,type="full",rule=h,host=h,url="https://"+h+"/",markers="",
                           source="retired operation "+entry["operation_id"],published_rule=False,
                           retirement_operation_id=entry["operation_id"],direct_reasons=metadata.get("reasons",[]),research=metadata)
            recovery.append(h)
    monitor=[]
    if daily and manifest.get("event")=="schedule" and retirement_registry is not None:
        from parking_monitor import due_hosts as monitor_due, COHORT as MONITOR_COHORT
        # Never let the historical UNKNOWN rotation reopen a restored name
        # independently of its generation-bound monitoring cadence.
        restored={h for h,e in retirement_registry["domains"].items() if e["status"]=="restored"}
        for h in restored|{h for h,r in domains.items() if r.get("source")==MONITOR_COHORT}:
            targets.pop(h,None)
        due=monitor_due(retirement_registry,state,exact,suffix,archive,cycle_key,
                             allowed=lambda h:not forbidden(h,categories,reviews,excluded))
        # U1/U2/U3 failures are only scheduling hints. Do not disturb a
        # generation-bound nine-day parking streak or archive rotation.
        triggered=sorted(h for h in health if facts.get(h,{}).get("degraded",False)
            and h in exact and h not in archive and h not in restored and h not in retirement_registry["domains"]
            and not forbidden(h,categories,reviews,excluded)
            and not any(matches(h,{"domain_suffix":[root]}) for root in suffix)
            and (not domains.get(h) or
                 (domains[h].get("source")==MONITOR_COHORT and not domains[h].get("parking_receipts")))
            and (h in pending or domains.get(h,{}).get("next_check_after",cycle_key)<=cycle_key)
            and not (domains.get(h,{}).get("cycle_key")==cycle_key and credited(h)))
        critical=[h for h in due if domains.get(h,{}).get("parking_receipts") or h in restored
                  or domains.get(h,{}).get("quarantine_status")=="promoted"]
        for h in list(dict.fromkeys(critical+triggered+due))[:PUBLISHED_LIMIT]:
            if h in targets: continue
            targets[h]=dict(cohort=MONITOR_COHORT,type="full",rule=h,host=h,url="https://"+h+"/",markers="",
                            source="published exact parking monitor",published_rule=True,direct_reasons=[],
                            scheduler_degradation=h in triggered)
            monitor.append(h)
    deferred=[]
    first_pending={}
    discovery_cohort=[]
    if daily:
        archived={h for h,row in targets.items() if row["cohort"]=="weekly_unknown"}
        day=date.fromisoformat(manifest["cycle_key"])
        yesterday=(day-timedelta(days=1)).isoformat()
        candidates=set(targets)-archived
        # Reserve at most half of the common budget for day-2
        # confirmation; the rest advances oldest/unmeasured candidates.
        confirm={h for h in candidates-set(monitor)-set(recovery) if domains.get(h,{}).get("cycle_key")==yesterday
                       and domains[h].get("consecutive_success_cycles")==1
                       and (targets[h].get("source")=="manual hold review only" or
                            direct_reasons(h) & (set(targets[h]["direct_reasons"])|{"ru_asn_ip"}))}
        # Store first-seen dates even for deferred base candidates; no
        # promotion authority or liveness data is attached to this map.
        seen={h:v for h,v in seen.items() if (not blocked(h) or (h in candidates and holds.get(h,False))) and not covered(h) and (h in queue or h in domains or h in pending or h in candidates)} | oldest_dates(
                  {h: targets[h] for h in candidates}, domains, seen, day, go_binary=go_binary)
        # Keep only pending first-observation metadata, not a second history.
        # Legacy day-only scheduler entries are not fabricated into timestamps.
        from domain_verification_state import first_observation, SOURCE
        prior_meta=state.get("scheduler_first_observation",{})
        # A retained backlog entry may be temporarily ineligible (backoff or
        # pending retry). Do not reset its inception when it becomes due again.
        first_pending={h:m for h,m in prior_meta.items() if h in seen and h not in domains}
        for h in sorted(candidates):
            if h in domains:
                continue
            research=queue.get(h)
            legacy_day=state.get("scheduler_seen",{}).get(h)
            if legacy_day and h not in prior_meta and research and research.get("first_seen_at","")[:10]>legacy_day:
                research=dict(research,first_seen_quality="retained_only")
            observed=manifest.get("planned_at") if not legacy_day else None
            meta=first_observation(prior_meta.get(h,{}),research=research,
                                   checked_at=observed,source=SOURCE.get(targets[h]["cohort"],targets[h]["cohort"]))
            if not meta:
                continue
            if h in prior_meta or h not in queue:
                first_pending[h]=meta
            if targets[h].get("published_rule") or h in recovery or h in monitor:
                continue  # existing/retired rules are not newly discovered domains
            if h not in prior_meta and h not in state.get("research_queue",{}) and h not in state.get("scheduler_seen",{}) and meta.get("first_seen_quality")=="observed":
                discovery_cohort.append(dict(host=h,**meta))
        if len(seen)>SEEN_CAP:
            raise ValueError("VPN scheduler backlog exceeds cap")
        # Resource bound for this run, not a quota accumulated across UTC days.
        # Keep archive priority and the existing priority lanes; prior credited
        # observations were already removed by admissible().
        if len(archived)>RUN_TARGET_CAP:
            raise ValueError("archive rotation exceeds per-run shard limit")
        cap=RUN_TARGET_CAP-len(archived)
        schedule=schedule_candidates(targets,archived,domains,seen,day,pending,confirm,recovery,monitor,cap,go_binary=go_binary)
        deferred=schedule["deferred"]
        targets={h:targets[h] for h in schedule["keep"]}
    out=dict(manifest,targets=[targets[h] for h in sorted(targets)],research_queue=queue,
             deferred_candidates=deferred,
             batch_count=(len(targets)+BATCH_SIZE-1)//BATCH_SIZE)
    if daily:
        out["scheduler_seen"]=seen
        out["scheduler_first_observation"]=first_pending
        out["discovery_cohort"]=discovery_cohort
        out["scheduler_lanes"]={k:len(v) for k,v in schedule["lanes"].items()}
        out["deferred_queue_age_days"]=schedule["deferred_age_days"]
        out["deferred_queue_age_missing"]=schedule["deferred_age_missing"]
    return out

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("base",type=Path);p.add_argument("dat",type=Path);p.add_argument("output",type=Path)
    p.add_argument("--corporate",type=Path);p.add_argument("--official",type=Path)
    p.add_argument("--dat-decoder",type=Path)
    p.add_argument("--fresh",action="store_true")
    p.add_argument("--pilot",action="store_true")
    p.add_argument("--calibration-pilot",action="store_true")
    p.add_argument("--russian-ca-pilot",action="store_true")
    a=p.parse_args()
    manifest=json.loads((a.base/"manifest.json").read_text())
    for key,var in (("source_run","GITHUB_RUN_ID"),("source_sha","GITHUB_SHA"),("source_attempt","GITHUB_RUN_ATTEMPT")):
        if str(manifest.get(key))!=os.environ.get(var):
            raise ValueError("base plan provenance mismatch")
    categories=parse_dat(a.dat,go_binary=a.dat_decoder.resolve() if a.dat_decoder is not None else None)
    reviews=read_reviews(Path("data/v11-external-domain-review.tsv"))
    excluded=excluded_names()
    if manifest.get("event")!=os.environ.get("GITHUB_EVENT_NAME") or bool(manifest.get("full_weekly_run"))!=manual_full():
        raise ValueError("weekly mode provenance mismatch")
    state,tip=snapshot() if weekly_report(manifest) else ({"domains":{}},None)
    if weekly_report(manifest) and manifest.get("cycle_key") and not a.pilot:
        from research_backlog_recovery import recover
        state=recover(state,tip,manifest["cycle_key"])
    from build_domain_research_queue import corporate_candidates
    new={}
    proof=None
    if a.corporate and (a.corporate/"geosite_RU_discovery_review_queue.tsv").is_file():
        inventory=core_inventory(a.corporate, go_binary=a.dat_decoder.resolve() if a.dat_decoder else None)
        if inventory is not None:
            proof, policy, _ = inventory
            new=corporate_candidates(a.corporate/"geosite_RU_discovery_review_queue.tsv",
                                     core_snapshot=proof, policy=policy,
                                     go_binary=a.dat_decoder.resolve() if a.dat_decoder else None)
    if a.official is not None:
        from build_domain_research_queue import official_candidates, merge_provenance
        from fetch_official_endpoints import maintenance_exclusions
        official=official_candidates(a.official,base=manifest["source_sha"],
            run=manifest["source_run"],attempt=manifest["source_attempt"],
            event=manifest["event"],rolling_sha=os.environ["OFFICIAL_ROLLING_SHA"],
            categories=categories,reviews=reviews,banned=maintenance_exclusions(),
            weekly_holds=reviewed_weekly_holds(),
            go_binary=a.dat_decoder.resolve() if a.dat_decoder else None)
        for host,meta in official.items():
            new[host]=merge_provenance(new.get(host,{}),meta)
        print(f"OFFICIAL_ENDPOINT_INTAKE admitted={len(official)} authorization=false")
    for host,rationale in traffic_candidates().items():
        from build_domain_research_queue import merge_provenance
        from datetime import datetime, timezone
        seen = datetime.now(timezone.utc).isoformat()
        new[host]=merge_provenance(new.get(host, {}),
            {"reasons":["direct_traffic_candidate"],"signals":["DOCUMENTED_DIRECT"],
             "seeds":[],"evidence":rationale,"first_seen_at":seen,"first_source":"direct_traffic_candidate","first_seen_quality":"observed","last_seen_at":seen})
    from retired_domains import read as read_registry, PATH as RETIRED_PATH
    registry=read_registry(RETIRED_PATH) if RETIRED_PATH.is_file() else None
    from pipeline_telemetry import Counters
    prescreen_counts=Counters()
    health={}
    if weekly_report(manifest) and manifest.get("cycle_key") and not a.pilot:
        day=date.fromisoformat(manifest["cycle_key"])
        ru=categories["RU"]
        suspended=[h for h,row in state["domains"].items() if row.get("vpn_suspended")
                   and row.get("next_check_after","9999-12-31")<=day.isoformat()
                   and not forbidden(h,categories,reviews,excluded) and not matches(h,ru)
                   and row.get("quarantine_status") not in {"promoted","excluded","evicted"}]
        archive=set(manifest.get("archive_hosts",[]))
        # Sample only current exact rules, never compact roots or shared
        # parent coverage. A failed cheap probe does not become a verdict.
        published=[h for h in ru.get("domain",[]) if h not in archive
                   and not forbidden(h,categories,reviews,excluded)
                   and (not state["domains"].get(h) or
                        (state["domains"][h].get("source")=="published_parking"
                         and not state["domains"][h].get("parking_receipts")))]
        health=prescreen(suspended,published,day,counters=prescreen_counts,
                         go_binary=a.dat_decoder.resolve() if a.dat_decoder else None)
    out=augment(manifest,categories,reviews,excluded,state,new,fresh=a.fresh,pilot=a.pilot,retirement_registry=registry,health=health,manual_holds=reviewed_weekly_holds(),
                go_binary=a.dat_decoder.resolve() if a.dat_decoder else None)
    if a.calibration_pilot or a.russian_ca_pilot:
        if not a.pilot or os.environ.get("GITHUB_EVENT_NAME")!="pull_request":
            raise ValueError("calibration targets restricted to read-only PR pilot")
        hosts=("avito.io","mts.digital","users.hassle.online","stormwall.network",
               "hooks.zapier.com","fp.hybrid.ai","nspk.com","ok.games","myip.ws",
               "payzonaecom.com","rutube.tv","ivicdn.com","o7.com",
               "online-service-account.com","geoip.nekudo.com")
        if a.russian_ca_pilot:
            hosts=("online-service-account.com","nspk.com","ok.games")
        existing={row["host"]:row for row in out["targets"]}
        out["targets"]=[existing.get(h,dict(cohort="weekly_hold",type="full",rule=h,host=h,
            url="https://"+h+"/",markers="",source="calibration diagnostic only",direct_reasons=[])) for h in hosts]
        out["batch_count"]=1
    from weekly_vpn_evidence_contract import VERSION
    out["operation_counts"]=prescreen_counts.snapshot()
    same_day={r["host"]:state["domains"][r["host"]] for r in out["targets"]
        if out.get("cycle_key") and state["domains"].get(r["host"],{}).get("cycle_key")==out["cycle_key"]}
    facts=prior_facts(same_day,go_binary=a.dat_decoder.resolve() if a.dat_decoder else None) if same_day else {}
    out["previously_credited_this_cycle"]=[r["host"] for r in out["targets"] if facts.get(r["host"],{}).get("credited")]
    out["evidence_contract"]=VERSION
    out["canary_required"]=True
    out["tls_trust_store_required"]=True
    out["state_tip"]=tip
    out["core_snapshot"]=proof
    rules=categories["RU"]
    redirect_data="".join("full:"+h+"\n" for h in sorted(set(rules.get("domain",[]))))+"".join("domain:"+h+"\n" for h in sorted(set(rules.get("domain_suffix",[]))))
    out["redirect_rules_sha256"]=hashlib.sha256(redirect_data.encode()).hexdigest()
    out["batch_policy"]=POLICY
    from discovery_cursor_artifact import native
    request=dict(manifest=json.dumps(out,indent=2,sort_keys=True)+"\n",
                 redirect=redirect_data,core_proof=json.dumps(proof) if proof else "")
    args=[a.output]+([a.corporate] if proof else [])
    outputs=native("vpn-effective-plan","write",*args,raw=json.dumps(request).encode(),
                   go_binary=a.dat_decoder.resolve() if a.dat_decoder else None)
    with open(os.environ["GITHUB_OUTPUT"],"ab") as f:
        f.write(outputs)
    print(f"RESEARCH_QUEUE new={len(new)} pending={len(out['research_queue'])} vpn_targets={len(out['targets'])}")
    if out.get("cycle_key"):
        print("DAILY_PLAN "+json.dumps(dict(cycle_key=out["cycle_key"],archived=sum(r["cohort"]=="weekly_unknown" for r in out["targets"]),candidates=sum(r["cohort"]!="weekly_unknown" for r in out["targets"]),batches=out["batch_count"],deferred=len(out.get("deferred_candidates",[])),state_domains=len(state["domains"]),state_schema=state.get("schema_version"),state_tip=tip),sort_keys=True))

if __name__=="__main__":
    main()
