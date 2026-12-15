"""Merge trusted research observations into the bounded weekly VPN plan.

The queue is data only; neither a CT co-SAN nor feed membership authorizes RU.
"""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
from datetime import date,timedelta,datetime,timezone

from weekly_vpn_classify import SUCCESS, FAILURE, PROHIBITED

from build_geosite_srs import parse_dat
from routing_assertions import matches
from weekly_vpn_plan import valid_host, compacted, BATCH_SIZE, DAILY_CANDIDATE_CAP, DAILY_PLAN_CAP, reviewed_weekly_holds
from weekly_run import weekly_report, manual_full
from weekly_vpn_partition import POLICY, balanced_batches, FIELDS
from persist_domain_verification import REF, remote_sha, git, load_state, BOT, MESSAGE

from weekly_vpn_scheduler import (SEEN_CAP,HEALTH_LIMIT,PUBLISHED_LIMIT,oldest_date,select_candidates,
                                  revived,degradation,rotating_slice,cheap_health)

MAX_QUEUE=2000
MAX_NEW=40
ALLOWED_REASONS={"corporate_san_or_seed","trusted_external_ru_feed","direct_traffic_candidate","ru_asn_ip"}

# Read the authoritative Go arrays; fail closed on unexpected syntax rather
# than silently losing exclusions. Retain both reviewed ACE and U-label names.
from research_exclusions import GO_EXCLUSION_ARRAYS, MANDATORY_BANS, reviewed_exclusions

def excluded_names(root=Path(".")):
    return set(reviewed_exclusions(root.resolve()))

def credited_measurement(prior):
    # State.update records a row only after trusted complete multi-ASN
    # evidence; degraded exits never advance it. Check the persisted fields
    # rather than treating a lock, attempted run, or a bare cycle key as credit.
    try:
        checked=datetime.fromisoformat(prior["last_checked_at"].replace("Z","+00:00"))
        asns=prior["last_asns"]
        cycle=prior.get("cycle_key")
        return (checked.tzinfo is not None
                and (not cycle or checked.astimezone(timezone.utc).date().isoformat()==cycle)
                and isinstance(asns,list) and len({int(a) for a in asns})>=2
                and all(str(a).isdecimal() and int(a)>0 for a in asns)
                and prior["last_status"] in (SUCCESS|FAILURE|PROHIBITED|{"INFRASTRUCTURE","UNREGISTERED"})
                and re.fullmatch(r"[0-9]+",str(prior["last_run_id"])) is not None)
    except (KeyError,TypeError,ValueError,AttributeError):
        return False

def prior_direct_reasons(prior):
    # Geo-DNS/CORE is discovered during the first diagnostic pass. The
    # collector must prove it again; do not copy it into direct_reasons.
    if not credited_measurement(prior) or prior.get("last_status") not in SUCCESS:
        return set()
    receipts=prior.get("success_receipts",[])
    if not receipts:
        return set()
    last=receipts[-1]
    if (str(last.get("run_id"))!=str(prior.get("last_run_id"))
            or last.get("cycle_key",last.get("week_key"))!=prior.get("cycle_key",prior.get("last_week_key"))):
        return set()
    return set(last.get("reasons",[])) & ALLOWED_REASONS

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

def core_snapshot(folder):
    if not folder:
        return None
    names={"geoip_RU_company_asn_core_bgp_prefixes.txt":"core.txt",
           "geoip_RU_company_asn_policy.tsv":"policy.tsv"}
    receipt=folder/"geosite_RU_geoip_upstream.json"
    if not receipt.is_file():
        return None
    proof=json.loads(receipt.read_text())
    if proof.get("repository")!="SpeedeMiner/Geoip-ru-server" or not re.fullmatch(r"latest-geoip-client-v[0-9]+",proof.get("tag","")):
        raise ValueError("invalid GeoIP receipt")
    from discover_corporate_domains import read_policy,read_core_prefixes
    for name,file in names.items():
        data=(folder/file).read_bytes()
        asset=proof["assets"][name]
        if len(data)!=asset["size"] or hashlib.sha256(data).hexdigest()!=asset["sha256"]:
            raise ValueError("corporate prefix digest mismatch")
    prefixes=read_core_prefixes(folder/"core.txt",read_policy(folder/"policy.tsv"))
    if len(prefixes)!=proof["validated_core_prefixes"]:
        raise ValueError("corporate prefix count mismatch")
    return proof

def augment(manifest,categories,reviews,excluded,state,new,*,fresh=False,pilot=False,retirement_registry=None,health=None,manual_holds=(),daily_budget=None):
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
    # Rebuild the backlog in stable order, even when a host appears in
    # base_candidates or was reintroduced by the current discovery feed.
    # Reapply the current official Level0 policy to retained reasonless
    # documentation records too, including newly retired names and HOLDs.
    from fetch_official_endpoints import level0
    official_bans=excluded | {h for h,row in (retirement_registry or {}).get("domains",{}).items()
                               if row["status"]=="retired"}
    queue={h:queue[h] for h in sorted(queue)
           if h not in archive and not blocked(h) and not covered(h)
           and (queue[h]["reasons"] or level0(h,categories,reviews,official_bans,manual_holds) is None)}
    if len(queue)>MAX_QUEUE:
        raise ValueError("research backlog cap; review before expanding")
    exact=set(ru.get("domain",[]))
    suffix=set(ru.get("domain_suffix",[]))
    if daily:
        for h,meta in pending.items():
            if meta["cohort"] in {"weekly_delta","weekly_hold","corporate_audit"} and h not in archive:
                targets.setdefault(h,dict(host=h,cohort=meta["cohort"],type=meta["type"],rule=h,
                    url="https://"+h+"/",markers="",source="retry omitted VPN shard"))
        for h,prior in domains.items():
            if h not in archive and prior.get("vpn_suspended") and revived(prior,health.get(h,{})):
                cohort={"external_candidate":"weekly_hold","corporate_audit":"corporate_audit"}.get(prior.get("source"))
                if cohort:
                    targets.setdefault(h,dict(host=h,cohort=cohort,type=prior["rule_type"].rstrip(":"),rule=h,
                        url="https://"+h+"/",markers="",source="U1/U2 revival"))
    manual_holds=set(manual_holds)
    manual_context=daily and (manifest.get("event")=="schedule" or
                              (manifest.get("event")=="workflow_dispatch" and manifest.get("full_weekly_run") is True))
    if manual_context:
        # The Go list is the authoritative cohort. A same-name delta must not
        # silently replace a checked-in non-import decision with DIRECT evidence.
        for h in manual_holds & set(targets) - archive:
            if targets[h]["cohort"]!="weekly_unknown":
                targets[h].update(cohort="weekly_hold",type="domain",rule=h)
    def explicit_hold(host,row):
        # Only current reviewed HOLD entries in a trusted scheduled plan.
        # Reject, protected categories, compact roots and retired names remain blocked.
        if not (manual_context and row["cohort"]=="weekly_hold"
                and (host in manual_holds or reviews.get(host)=="hold")
                and reviews.get(host)!="reject" and host not in archive and not terminal(host)):
            return False
        if retirement_registry and host in retirement_registry["domains"]:
            return False
        if any(status=="reject" and (host==name or host.endswith("."+name)) for name,status in reviews.items()):
            return False
        return not forbidden(host,categories,{h:s for h,s in reviews.items() if h!=host},excluded)
    def admissible(host,row):
        if manual_context and host in manual_holds and row["cohort"]!="weekly_unknown" and not explicit_hold(host,row):
            return False
        if blocked(host) and not explicit_hold(host,row):
            if not (row["cohort"]=="weekly_unknown" and domains.get(host,{}).get("quarantine_status")=="evicted"
                    and not forbidden(host,categories,reviews,excluded)):
                return False
        prior=domains.get(host,{})
        if cycle_key and prior.get("cycle_key")==cycle_key and credited_measurement(prior):
            return False
        if row["cohort"]=="weekly_unknown":
            # This cohort audits existing published rules, not promotion.
            # Preserve live explicit typed rules; a covered candidate is
            # redundant, but a covered UNKNOWN is the point of the audit.
            return host in (exact if row["type"]=="full" else suffix)
        if daily:
            if explicit_hold(host,row) and host not in pending and prior.get("last_status") in SUCCESS:
                from domain_verification_state import streak
                receipts=streak(prior,"success_receipts",2,1,SUCCESS,True,daily=True)
                if (receipts and all(c.get("manual_hold") is True and c.get("reasons")==[] for c in receipts)
                        and 0<=(date.fromisoformat(cycle_key)-date.fromisoformat(prior["cycle_key"])).days<7):
                    return False
            if prior.get("vpn_suspended") and not revived(prior,health.get(host,{})):
                return False
            if (host not in pending and not prior.get("vpn_suspended") and prior.get("next_check_after")
                    and cycle_key<prior["next_check_after"]):
                return False
        return not covered(host)
    targets={h:row for h,row in targets.items() if admissible(h,row)}
    def rank(host):
        prior=domains.get(host,{})
        # Give a successful first observation its next consecutive week;
        # otherwise oldest/unmeasured candidate first.
        return (0 if prior.get("consecutive_success_cycles")==1 else 1,
                prior.get("cycle_key") or prior.get("last_week_key",""),host)
    selected=[h for h in sorted(queue,key=rank)
              if not (manual_context and h in manual_holds)
              and admissible(h,{"cohort":"corporate_audit"})
              and (queue[h]["reasons"] or not credited_measurement(domains.get(h,{}))
                   or "ru_asn_ip" in prior_direct_reasons(domains.get(h,{})))]
    if not daily:
        selected=selected[:(2 if pilot else MAX_NEW)]
    if pilot and selected:
        targets=dict(list(sorted(targets.items()))[:max(0,4-len(selected))])
    for host in selected:
        if targets.get(host,{}).get("cohort")=="weekly_unknown":
            continue
        metadata=queue[host]
        if not metadata["reasons"] and host in targets:
            targets[host]["research"]=metadata
            continue
        targets[host]=dict(cohort="corporate_audit",type="full",rule=host,host=host,
                           url="https://"+host+"/",markers="",source="corporate research queue",
                           direct_reasons=metadata["reasons"],research=metadata)
    for host,row in targets.items():
        row["published_rule"]=(row["cohort"]=="weekly_unknown" and host in (exact if row["type"]=="full" else suffix))
        if explicit_hold(host,row):
            row["source"]="manual hold review only"
            row["direct_reasons"]=[]
            if host in queue:
                row["research"]=queue[host]
        elif row["cohort"]=="weekly_delta" and fresh and row.get("source")!="retry omitted VPN shard":
            row["direct_reasons"]=["trusted_external_ru_feed"]
        else:
            row.setdefault("direct_reasons",[])
    # One reasonless diagnostic observation is enough unless its receipt
    # actually discovered a DIRECT reason. Do not confuse UNKNOWN liveness
    # rotation (which never requires promotion reasons) with diagnostics.
    targets={h:row for h,row in targets.items()
             if row["cohort"]=="weekly_unknown" or h in pending or row.get("source") in {"U1/U2 revival","manual hold review only"} or row["direct_reasons"]
             or not credited_measurement(domains.get(h,{}))
             or "ru_asn_ip" in prior_direct_reasons(domains.get(h,{}))}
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
        triggered=sorted(h for h,signal in health.items() if degradation(signal)
            and h in exact and h not in archive and h not in restored and h not in retirement_registry["domains"]
            and not forbidden(h,categories,reviews,excluded)
            and not any(matches(h,{"domain_suffix":[root]}) for root in suffix)
            and (not domains.get(h) or
                 (domains[h].get("source")==MONITOR_COHORT and not domains[h].get("parking_receipts")))
            and (h in pending or domains.get(h,{}).get("next_check_after",cycle_key)<=cycle_key)
            and not (domains.get(h,{}).get("cycle_key")==cycle_key and credited_measurement(domains[h])))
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
                            prior_direct_reasons(domains[h]) & (set(targets[h]["direct_reasons"])|{"ru_asn_ip"}))}
        # Store first-seen dates even for deferred base candidates; no
        # promotion authority or liveness data is attached to this map.
        seen={h:v for h,v in seen.items() if (not blocked(h) or (h in candidates and explicit_hold(h,targets[h]))) and not covered(h) and (h in queue or h in domains or h in pending or h in candidates)} | {h:oldest_date(h,targets[h],domains.get(h,{}),seen,day).isoformat()
              for h in sorted(candidates)}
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
        host_cap,candidate_cap=daily_budget if daily_budget is not None else (DAILY_PLAN_CAP,DAILY_CANDIDATE_CAP)
        if not (0<=host_cap<=DAILY_PLAN_CAP and 0<=candidate_cap<=DAILY_CANDIDATE_CAP):
            raise ValueError("invalid remaining daily budget")
        # Archive still has first claim on capacity. On a partial same-day
        # retry prioritize previously omitted members, then stable host order.
        chosen_archive=set(sorted(archived,key=lambda h:(h not in pending,h))[:host_cap])
        cap=min(candidate_cap,host_cap-len(chosen_archive))
        lock=state.get("daily_plan",{})
        if lock.get("cycle_key")==day.isoformat():
            # Never expand the completed day's candidate membership.
            eligible=candidates&set(lock["candidates"])
            if len(eligible)<=cap:
                keep=chosen_archive|eligible
                lanes={}
            else:
                allowed={h:targets[h] for h in chosen_archive|eligible}
                keep,lanes=select_candidates(allowed,chosen_archive,domains,seen,day,pending,confirm,recovery,monitor,cap)
        else:
            allowed={h:targets[h] for h in chosen_archive|candidates}
            keep,lanes=select_candidates(allowed,chosen_archive,domains,seen,day,pending,confirm,recovery,monitor,cap)
        deferred=sorted(set(targets)-keep)
        targets={h:targets[h] for h in keep}
        if len(targets)>host_cap or len(set(targets)-chosen_archive)>candidate_cap:
            raise ValueError("daily effective plan exceeds remaining cap")
    out=dict(manifest,targets=[targets[h] for h in sorted(targets)],research_queue=queue,
             deferred_candidates=deferred,
             batch_count=(len(targets)+BATCH_SIZE-1)//BATCH_SIZE)
    if daily:
        out["scheduler_seen"]=seen
        out["scheduler_first_observation"]=first_pending
        out["discovery_cohort"]=discovery_cohort
        out["scheduler_lanes"]={str(k):len(v) for k,v in lanes.items()}
        out["deferred_queue_age_days"]=[(day-date.fromisoformat(seen[h])).days for h in deferred if h in seen]
        out["deferred_queue_age_missing"]=sum(h not in seen for h in deferred)
    return out

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("base",type=Path);p.add_argument("dat",type=Path);p.add_argument("output",type=Path)
    p.add_argument("--corporate",type=Path);p.add_argument("--official",type=Path)
    p.add_argument("--fresh",action="store_true")
    p.add_argument("--pilot",action="store_true")
    p.add_argument("--calibration-pilot",action="store_true")
    p.add_argument("--russian-ca-pilot",action="store_true")
    a=p.parse_args()
    daily_audit=(os.environ.get("GITHUB_EVENT_NAME")=="pull_request"
                 and os.environ.get("GITHUB_HEAD_REF") in {"feat/daily-full-pipeline","fix/daily-approved-publication","feat/p1-3-resilient-vpn-and-scheduler"})
    if daily_audit and a.pilot:
        raise ValueError("daily audit must exercise the full bounded plan")
    manifest=json.loads((a.base/"manifest.json").read_text())
    for key,var in (("source_run","GITHUB_RUN_ID"),("source_sha","GITHUB_SHA"),("source_attempt","GITHUB_RUN_ATTEMPT")):
        if str(manifest.get(key))!=os.environ.get(var):
            raise ValueError("base plan provenance mismatch")
    categories=parse_dat(a.dat)
    reviews=read_reviews(Path("data/v11-external-domain-review.tsv"))
    excluded=excluded_names()
    if manifest.get("event")!=os.environ.get("GITHUB_EVENT_NAME") or bool(manifest.get("full_weekly_run"))!=manual_full():
        raise ValueError("weekly mode provenance mismatch")
    state,tip=snapshot() if weekly_report(manifest) or daily_audit else ({"domains":{}},None)
    if weekly_report(manifest) and manifest.get("cycle_key") and not a.pilot:
        from research_backlog_recovery import recover
        state=recover(state,tip,manifest["cycle_key"])
    from build_domain_research_queue import corporate_candidates
    new={}
    proof=None
    if a.corporate and (a.corporate/"geosite_RU_discovery_review_queue.tsv").is_file():
        proof=core_snapshot(a.corporate)
        if proof is not None:
            from discover_corporate_domains import read_policy
            new=corporate_candidates(a.corporate/"geosite_RU_discovery_review_queue.tsv",
                                     core_snapshot=proof, policy=read_policy(a.corporate/"policy.tsv"))
    if a.official is not None:
        from build_domain_research_queue import official_candidates, merge_provenance
        from fetch_official_endpoints import maintenance_exclusions
        official=official_candidates(a.official,base=manifest["source_sha"],
            run=manifest["source_run"],attempt=manifest["source_attempt"],
            event=manifest["event"],rolling_sha=os.environ["OFFICIAL_ROLLING_SHA"],
            categories=categories,reviews=reviews,banned=maintenance_exclusions(),
            weekly_holds=reviewed_weekly_holds())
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
    if (weekly_report(manifest) or daily_audit) and manifest.get("cycle_key") and not a.pilot:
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
        health=cheap_health(rotating_slice(suspended,day,HEALTH_LIMIT)+rotating_slice(published,day,PUBLISHED_LIMIT),counters=prescreen_counts)
    from weekly_vpn_daily_budget import remaining
    daily_budget=(remaining(state,manifest["cycle_key"])
                  if weekly_report(manifest) and manifest.get("cycle_key") and not a.pilot else None)
    out=augment(manifest,categories,reviews,excluded,state,new,fresh=a.fresh,pilot=a.pilot,retirement_registry=registry,health=health,manual_holds=reviewed_weekly_holds(),daily_budget=daily_budget)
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
    out["previously_credited_this_cycle"]=[r["host"] for r in out["targets"]
        if out.get("cycle_key") and state["domains"].get(r["host"],{}).get("cycle_key")==out["cycle_key"]
        and credited_measurement(state["domains"][r["host"]])]
    out["evidence_contract"]=VERSION
    out["canary_required"]=True
    out["tls_trust_store_required"]=True
    out["state_tip"]=tip
    out["core_snapshot"]=proof
    a.output.mkdir()
    rules=categories["RU"]
    redirect_data="".join("full:"+h+"\n" for h in sorted(set(rules.get("domain",[]))))+"".join("domain:"+h+"\n" for h in sorted(set(rules.get("domain_suffix",[]))))
    (a.output/"redirect-rules.txt").write_text(redirect_data)
    out["redirect_rules_sha256"]=hashlib.sha256(redirect_data.encode()).hexdigest()
    if proof:
        (a.output/"core.txt").write_bytes((a.corporate/"core.txt").read_bytes())
        (a.output/"policy.tsv").write_bytes((a.corporate/"policy.tsv").read_bytes())
        (a.output/"geosite_RU_geoip_upstream.json").write_text(json.dumps(proof))
    batches=balanced_batches(out["targets"])
    if len(batches)!=out["batch_count"]:
        raise ValueError("effective plan batch count mismatch")
    out["batch_policy"]=POLICY
    for i,rows in enumerate(batches):
        with (a.output/f"batch-{i:03d}.tsv").open("w",newline="") as stream:
            writer=csv.DictWriter(stream,fieldnames=FIELDS,delimiter="\t",extrasaction="ignore")
            writer.writeheader();writer.writerows(rows)
    (a.output/"manifest.json").write_text(json.dumps(out,indent=2,sort_keys=True)+"\n")
    with open(os.environ["GITHUB_OUTPUT"],"a") as f:
        f.write("batches="+json.dumps(list(range(out["batch_count"])))+"\n")
        f.write("has_targets="+str(bool(out["targets"])).lower()+"\n")
        f.write("plan_sha256="+hashlib.sha256((a.output/"manifest.json").read_bytes()).hexdigest()+"\n")
    print(f"RESEARCH_QUEUE new={len(new)} pending={len(out['research_queue'])} vpn_targets={len(out['targets'])}")
    if out.get("cycle_key"):
        print("DAILY_PLAN "+json.dumps(dict(cycle_key=out["cycle_key"],archived=sum(r["cohort"]=="weekly_unknown" for r in out["targets"]),candidates=sum(r["cohort"]!="weekly_unknown" for r in out["targets"]),batches=out["batch_count"],deferred=len(out.get("deferred_candidates",[])),state_domains=len(state["domains"]),state_schema=state.get("schema_version"),state_tip=tip),sort_keys=True))

if __name__=="__main__":
    main()
