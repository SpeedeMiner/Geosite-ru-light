"""Merge trusted research observations into the bounded weekly VPN plan.

The queue is data only; neither a CT co-SAN nor feed membership authorizes RU.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
from datetime import date

from weekly_vpn_classify import SUCCESS
from locked_geosite_inputs import core_snapshot, core_inventory

from locked_geosite_inputs import parse_dat
from locked_geosite_inputs import matches
from weekly_vpn_plan import valid_host, compacted, BATCH_SIZE, RUN_TARGET_CAP, reviewed_weekly_holds
from weekly_run import weekly_report, manual_full
from weekly_vpn_partition import POLICY
from persist_domain_verification import current_state_snapshot

from weekly_vpn_scheduler import finalize_request,lifecycle_request,prescreen

MAX_QUEUE=2000
ALLOWED_REASONS={"corporate_san_or_seed","trusted_external_ru_feed","direct_traffic_candidate","ru_asn_ip"}

# Read the authoritative Go arrays; fail closed on unexpected syntax rather
# than silently losing exclusions. Retain both reviewed ACE and U-label names.
from locked_geosite_inputs import GO_EXCLUSION_ARRAYS, MANDATORY_BANS, reviewed_exclusions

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
    from locked_geosite_inputs import native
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
    return current_state_snapshot()

def augment(manifest,categories,reviews,excluded,state,new,*,fresh=False,pilot=False,retirement_registry=None,health=None,manual_holds=(),go_binary=None):
    queue=dict(state.get("research_queue",{}))
    if not isinstance(queue,dict) or len(queue)>MAX_QUEUE:
        raise ValueError("invalid research backlog")
    from locked_geosite_inputs import merge_provenance, weak_diagnostic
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
    cycle_key=manifest.get("cycle_key")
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
    from locked_geosite_inputs import native
    retired=(retirement_registry or {}).get("domains",{})
    request=dict(categories=categories,reviews=reviews,excluded=sorted(excluded),manual_holds=sorted(manual_holds),
        retired=sorted(h for h,row in retired.items() if row["status"]=="retired"),retirement_names=sorted(retired),
        archive=sorted(archive),targets=targets,queue=queue,domains=admission_domains(domains),pending=pending,health=health,
        hold_cooldown=sorted(hold_cooldown),cycle=cycle_key or "",planned_at=manifest.get("planned_at") or "",daily=daily,manual_context=manual_context,pilot=pilot,fresh=fresh)
    admission=json.loads(native("vpn-effective-plan","admit",raw=json.dumps(request).encode(),go_binary=go_binary))
    targets,queue,facts,holds=(admission[k] for k in ("targets","queue","facts","holds"))
    # Both generation-bound lanes consume the common per-run scheduler cap.
    recovery,monitor=[],[]
    if daily and manifest.get("event")=="schedule" and retirement_registry is not None:
        lifecycle=lifecycle_request("lifecycle",retirement_registry,state,cycle_key,go_binary=go_binary,
            targets=targets,new=new,health=health,facts=facts,pending=sorted(pending),
            categories=categories,reviews=reviews,excluded=sorted(excluded),archive=sorted(archive))
        targets,recovery,monitor=(lifecycle[k] for k in ("targets","recovery","monitor"))
    deferred=[]
    if daily:
        finalized=finalize_request(targets,queue,state,manifest,categories,reviews,excluded,
                                   facts,holds,recovery,monitor,go_binary=go_binary)
        targets=finalized["targets"]
        schedule=finalized["schedule"]
        deferred=schedule["deferred"]
    out=dict(manifest,targets=[targets[h] for h in sorted(targets)],research_queue=queue,
             deferred_candidates=deferred,
             batch_count=max((len(targets)+BATCH_SIZE-1)//BATCH_SIZE, min(6,len(targets))))
    if daily:
        out["scheduler_seen"]=finalized["seen"]
        out["scheduler_first_observation"]=finalized["first_pending"]
        out["discovery_cohort"]=finalized["discovery_cohort"]
        out["scheduler_lanes"]={k:len(v) for k,v in schedule["lanes"].items()}
        out["deferred_queue_age_days"]=schedule["deferred_age_days"]
        out["deferred_queue_age_missing"]=schedule["deferred_age_missing"]
    return out

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("base",type=Path);p.add_argument("dat",type=Path);p.add_argument("output",type=Path)
    p.add_argument("--corporate",type=Path);p.add_argument("--official",type=Path)
    p.add_argument("--dat-decoder",type=Path)
    p.add_argument("--dns-probe", type=Path, default=os.environ.get("UTLS_DNS_PREFILTER_PROBE"))
    p.add_argument("--no-dns-prefilter", action="store_true")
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
        from locked_geosite_inputs import recover
        state=recover(state,tip,manifest["cycle_key"],go_binary=a.dat_decoder.resolve() if a.dat_decoder else None)
    from locked_geosite_inputs import corporate_candidates
    new={}
    proof=None
    if a.corporate and (a.corporate/"geosite_RU_discovery_review_queue.tsv").is_file():
        inventory=core_inventory(a.corporate, go_binary=a.dat_decoder.resolve() if a.dat_decoder else None)
        if inventory is not None:
            proof, policy, _ = inventory
        else:
            policy=None
            print("CORPORATE_INTAKE warning=missing_CORE_inventory core=false")
        new=corporate_candidates(a.corporate/"geosite_RU_discovery_review_queue.tsv",
                                 core_snapshot=proof, policy=policy,
                                 go_binary=a.dat_decoder.resolve() if a.dat_decoder else None)
    if a.official is not None:
        from locked_geosite_inputs import official_candidates, merge_provenance
        from locked_geosite_inputs import maintenance_exclusions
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
        from locked_geosite_inputs import merge_provenance
        from datetime import datetime, timezone
        seen = datetime.now(timezone.utc).isoformat()
        new[host]=merge_provenance(new.get(host, {}),
            {"reasons":["direct_traffic_candidate"],"signals":["DOCUMENTED_DIRECT"],
             "seeds":[],"evidence":rationale,"first_seen_at":seen,"first_source":"direct_traffic_candidate","first_seen_quality":"observed","last_seen_at":seen})
    from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('retired_domains'); read_registry = _w4_m.read; RETIRED_PATH = _w4_m.PATH
    registry=read_registry(RETIRED_PATH) if RETIRED_PATH.is_file() else None
    from locked_geosite_inputs import Counters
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
    if not a.no_dns_prefilter and out["targets"]:
        from weekly_vpn_dns_prefilter import screen_targets
        if a.dns_probe is None:
            raise ValueError("DNS prefilter requires --dns-probe or UTLS_DNS_PREFILTER_PROBE; use --no-dns-prefilter to disable")
        out["targets"], skipped = screen_targets(out["targets"], a.dns_probe.resolve())
        out["dns_prefilter_skipped"] = skipped
        count = len(out["targets"])
        out["batch_count"] = max((count+BATCH_SIZE-1)//BATCH_SIZE, min(6,count))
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
    from locked_geosite_inputs import native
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
