"""Consolidate manual decisions into one report-only draft. No policy writes."""
import argparse
from contextlib import contextmanager
from datetime import date
from hashlib import sha256
import json
import os
from pathlib import Path
from locked_geosite_inputs import atomic_text
import re

import publish_weekly_review as writer
from apply_auto_promotion import digest, overlaps, proposals
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('augment_weekly_vpn_plan'); read_reviews = _w4_m.read_reviews
from locked_geosite_inputs import parse_dat
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('check_domain_registration'); registration_psl = _w4_m.registration_psl; registry_transport = _w4_m.registry_transport
from domain_verification_codec import read_state
from domain_verification_state import published, streak, validate, verified_cycle
from locked_geosite_inputs import level0_many, maintenance_exclusions, validate_official_input
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('parking_lifecycle'); current_receipts = _w4_m.current_receipts; valid_scope = _w4_m.valid_scope; valid_receipt = _w4_m.valid_receipt
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('maintenance_closure'); closure_streak = _w4_m.current_streak; valid_closure = _w4_m.valid_receipt
from locked_geosite_inputs import CATEGORIES, matches, load as load_assertions
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('weekly_vpn_classify'); SUCCESS = _w4_m.SUCCESS
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('weekly_vpn_plan'); valid_host = _w4_m.valid_host; compacted = _w4_m.compacted; reviewed_weekly_holds = _w4_m.reviewed_weekly_holds

BRANCH="auto/maintenance-review"
BRANCH_REF="refs/heads/"+BRANCH
REPORT="reviews/maintenance.md"
TITLE="Review Geosite RU maintenance dossier"
MARKER="<!-- geosite-maintenance-review -->"
MESSAGE="chore: refresh Geosite RU maintenance dossier"
HEADER="# Geosite RU maintenance dossier\n"
MAX_CHECKS=4
CHILD_LABELS=("api","auth","cdn","mail","update","www")
DNS_RESOLVERS=("1.1.1.1","8.8.8.8")
OID=re.compile(r"[0-9a-f]{40}")


def approved_rules(path):
    rules={"domain":set(),"domain_suffix":set()}
    for line in path.read_text(encoding="utf-8").splitlines():
        line=line.split("#",1)[0].strip()
        if not line:
            continue
        kind,host=line.split(":",1)
        if kind not in {"full","domain"} or not host:
            raise ValueError("invalid approved rule")
        rules["domain" if kind=="full" else "domain_suffix"].add(host)
    return rules


def provenance(cycle):
    """Expose receipt identity and types, not raw responses or exit IPs."""
    result={"run_id":str(cycle["run_id"]),"source_sha":cycle["source_sha"],
            "cycle":cycle.get("cycle_key",cycle.get("week_key")),
            "verdict":cycle["verdict"],"reasons":sorted(set(cycle.get("reasons",[]))),
            "asns":[]}
    parking=cycle.get("verdict")=="PARKED" and valid_receipt(cycle,verified_cycle)
    closure=valid_closure(cycle,verified_cycle)
    if cycle.get("manual_hold") is True:
        result["manual_hold"]=True
    for asn,proof in sorted(cycle["asns"].items(),key=lambda item:int(item[0])):
        item={"asn":str(asn),"evidence_sha256":proof["sha256"]}
        if parking:
            item["signal_categories"]=proof["parking"]["categories"]
            item["fingerprints"]=proof["parking"]["fingerprints"]
            item["registry_sha256"]=proof["parking"]["registry_sha256"]
        if closure:
            item["service_closed"]=proof["service_closed"]
        result["asns"].append(item)
    research=cycle.get("research")
    if isinstance(research,dict):
        result["research_sha256"]=digest(research)
    if isinstance(cycle.get("core_snapshot"),dict):
        result["core_snapshot_sha256"]=digest(cycle["core_snapshot"])
    return result


def known_names(state,categories,approved,reviews,official):
    names=set(state["domains"])|set(state.get("research_queue",{}))|set(reviews)
    for rules in list(categories.values())+[approved]:
        for values in rules.values():
            names.update(values)
    names.update(x["host"] for x in official.get("candidates",[]))
    names.update(official.get("observed_hosts",[]))
    return {h.encode("idna").decode("ascii").lower() for h in names}


def children_of(host,names):
    return sorted(h for h in names if h.endswith("."+host))


def psl_resolvers(hosts):
    """Return ICANN registrable-root and full-PSL shared-zone lookups."""
    rows=registration_psl(sorted(set(hosts)))
    # Resolve registrable roots too: an ICANN root can be a PRIVATE shared
    # tenant suffix (for example github.io), whose semantics are not inferable
    # from the child hostname's ICANN-only registrable-root lookup.
    roots={row["root"] for row in rows.values() if row.get("root")}
    missing=roots-set(rows)
    if missing:
        rows.update(registration_psl(sorted(missing)))
    def root_for(host):
        return rows.get(host,{}).get("root")
    def shared_zone(root):
        return bool(rows.get(root,{}).get("shared_zone",False))
    return root_for, shared_zone


def dns_children(host):
    """Bounded independent DNS checks, NOT exhaustive subdomain discovery.

    Every standard child must return NXDOMAIN with negative SOA from both
    resolvers. NODATA, timeouts, wildcard answers and live DNS fail closed.
    No HTTP requests, no arbitrary IP destinations.
    """
    return registry_transport("children", host)


def absent_children(host,rows):
    expected={(label+"."+host,server) for label in CHILD_LABELS for server in DNS_RESOLVERS}
    try:
        return (len(rows)==len(expected) and {(r["host"],r["resolver"]) for r in rows}==expected
                and all(r["status"]=="nxdomain_soa" for r in rows))
    except (TypeError,KeyError):
        return False


def parking_dossier(state,categories,approved,reviews,banned,names,cycle,*,root_for,scope_checker,child_checker,golden=()):
    candidates=[]
    holds=[]
    pending=[]
    ru=categories["RU"]
    for host,row in sorted(state["domains"].items()):
        prohibited=row.get("prohibited_receipts",[])
        closure_history=[c for c in row.get("parking_receipts",row.get("failure_receipts",[])) if valid_closure(c,verified_cycle)]
        if not (row.get("manual_removal_review") or row.get("parking_receipts") or closure_history
                or any(c.get("verdict") in {"PARKED","SERVICE_CLOSED"} for c in prohibited)):
            continue
        receipts=row.get("parking_receipts",[])
        closed=closure_streak(row,cycle,verified_cycle)
        item={"host":host,"last_status":row["last_status"],
              "evidence_kind":"SERVICE_CLOSED" if closed else "PARKED",
              "closure_receipts":[provenance(c) for c in closure_history],
              "state_row_sha256":digest(row),"decision":"hold",
              "prohibited_receipts":[provenance(c) for c in prohibited
                                      if verified_cycle(c,{"PARKED"},False)]}
        reason=None
        if closed:
            receipts=closed
        elif row.get("last_status")!="PARKED":
            reason="service_closed_or_other_prohibited_without_current_verified_receipt"
        elif (not current_receipts(row,cycle,verified_cycle)
              or row.get("quarantine_status")!="ready_for_parked_exclusion"
              or row.get("parking_shadow_only") is not True):
            reason="need_current_verified_parking_receipt"
        if reason is not None:
            item["reason"]=reason
            holds.append(item)
            continue
        if not published(row) or row.get("rule_type")!="domain:" or host not in ru.get("domain_suffix",[]):
            reason="not_a_published_suffix_for_parked_go"
        elif host not in approved["domain_suffix"] or root_for(host)!=host:
            reason="unapproved_or_non_apex_scope"
        elif compacted(host) or not valid_host(host) or host in reviews or overlaps(host,categories,reviews,banned) or any(h==host or h.endswith("."+host) for h in golden):
            reason="protected_or_reviewed_scope"
        elif any(host!=r and host.endswith("."+r) for r in ru.get("domain_suffix",[])):
            reason="covered_by_parent_suffix"
        else:
            children=children_of(host,names)
            if children:
                item["known_descendants"]=children
                reason="known_descendants_require_independent_review"
        if reason:
            item["reason"]=reason
            holds.append(item)
            continue
        item["cycles"]=[provenance(c) for c in receipts]
        pending.append((host,row,item))
    selected=pending[:MAX_CHECKS]
    registrations=scope_checker([h for h,_,_ in selected]) if selected else {}
    for host,row,item in pending:
        if host not in registrations:
            item["reason"]="scope_budget_or_missing_registration"
        else:
            scope={"cycle_key":cycle,"run_id":row["last_run_id"],"registration":registrations[host]}
            if not valid_scope(dict(row,parking_scope=scope),root_for=root_for):
                item["reason"]="current_registry_scope_unconfirmed"
            else:
                dns=child_checker(host)
                item["descendant_dns"]=dns
                item["registry_scope_sha256"]=digest(scope)
                if not absent_children(host,dns):
                    item["reason"]="live_or_unconfirmed_standard_descendant"
                else:
                    item.update(decision="manual_review_only",target="internal/ruretired/parked.go",
                                rule="domain:"+host,known_descendants=[],
                                descendant_scope="known inventories plus six standard labels, two public DNS resolvers; not exhaustive")
                    candidates.append(item)
                    continue
        holds.append(item)
    return sorted(candidates,key=lambda x:x["host"]),sorted(holds,key=lambda x:x["host"])


def suffix_dossier(categories,approved,reviews,banned,promotion,*,root_for,shared_zone,weekly_holds=(),golden_forbidden=()):
    approved_full=set(categories["RU"].get("domain",[])) & approved["domain"]
    requested={p["rule"] for p in promotion["suffix_proposals"]}
    result=[]
    for row in proposals(approved_full,categories,reviews,banned,root_for):
        if row["rule"] not in requested:
            continue
        root=row["rule"].split(":",1)[1]
        if matches(root,categories["RU"]):
            continue
        shared=shared_zone(root)
        conflicts=sorted(h for h in set(weekly_holds)|set(golden_forbidden) if h==root or h.endswith("."+root))
        risk="known_private_public_suffix" if shared else "ownership_and_shared_tenancy_not_proven"
        result.append(dict(row,shared_zone_risk=risk,review_scope_conflicts=conflicts,
                           decision="hold_protected_scope" if conflicts else "hold_shared_zone" if shared else "manual_review_only",
                           required_review=["first-party ownership","shared tenant/CDN scope","unseen descendants","semantic floor and protected categories"]))
    return result


def hold_dossier(state,reviews,cycle,weekly_holds=()):
    confirmed=[]
    unconfirmed=[]
    weekly_holds=set(weekly_holds)
    for host in sorted(weekly_holds|{h for h,s in reviews.items() if s=="hold"}):
        if reviews.get(host)=="reject":
            continue
        origin="reviewedWeeklyHeldRoots" if host in weekly_holds else "external_review_tsv"
        row=state["domains"].get(host,{})
        receipts=streak(row,"success_receipts",2,1,SUCCESS,True,daily=True)
        reason="missing_two_verified_positive_cycles"
        if (receipts and all(c.get("manual_hold") is True and c.get("reasons")==[] for c in receipts)
                and row.get("source")=="external_candidate" and row.get("last_status") in SUCCESS):
            age=(date.fromisoformat(cycle)-date.fromisoformat(row["cycle_key"])).days
            if 0<=age<=30:
                confirmed.append({"host":host,"review_origin":origin,"decision":"hold_remains_manual","evidence_age_days":age,
                    "first_observation":{k:row[k] for k in ("first_seen_at","first_source","first_seen_quality") if k in row},
                    "cycles":[provenance(c) for c in receipts],
                    "state_row_sha256":digest(row),
                    "note":"Verified availability is not ownership or DIRECT authorization."})
                continue
            reason="stale_positive_evidence"
        unconfirmed.append({"host":host,"review_origin":origin,"reason":reason})
    return confirmed,unconfirmed


def make_dossier(state,categories,approved,reviews,banned,promotion,official,cycle,*,root_for,shared_zone,scope_checker,child_checker,golden=(),weekly_holds=(),golden_forbidden=(),go_binary=None):
    names=known_names(state,categories,approved,reviews,official)|set(weekly_holds)
    parked,parking_holds=parking_dossier(state,categories,approved,reviews,banned,names,cycle,
        root_for=root_for,scope_checker=scope_checker,child_checker=child_checker,golden=set(golden)|set(weekly_holds))
    confirmed,holds=hold_dossier(state,reviews,cycle,weekly_holds)
    reasons=level0_many((row["host"] for row in official["candidates"]),
        categories,reviews,banned,weekly_holds,go_binary=go_binary)
    endpoints=[row for row in official["candidates"] if reasons[row["host"]] is None]
    return {"schema_version":1,"production_authorization":False,
            "parking_candidates":[x for x in parked if x["evidence_kind"]=="PARKED"],"parking_holds":parking_holds,
            "service_closed":{"candidates":[x for x in parked if x["evidence_kind"]=="SERVICE_CLOSED"],
                              "status":"report_only_typed_closure_receipts",
                              "note":"One scheduled cycle with verified exact HTTPS 410, explicit shutdown text and independent strong DNS fingerprints on each of two RU ASNs; production verdict remains UNKNOWN."},
            "suffix_proposals":suffix_dossier(categories,approved,reviews,banned,promotion,
                                              root_for=root_for,shared_zone=shared_zone,weekly_holds=weekly_holds,golden_forbidden=golden_forbidden),
            "weekly_hold_confirmed":confirmed,"weekly_hold_pending":holds,
            "official_endpoint_candidates":endpoints,"official_source_health":official["sources"]}


def markdown(dossier):
    lines=[HEADER.rstrip(),"","Report only. No rules, exclusions, State, floor or release are changed.",
           "Merging this report does not approve a rule. Use the bound evidence directly in a reviewed policy PR; no report-only PR is required.",
           "Known-descendant and DNS checks are bounded; absence of all possible children is not asserted.",""]
    if dossier.get("input_provenance",{}).get("mode")=="read_only_pr_rehearsal":
        lines.extend(["READ-ONLY REHEARSAL — synthetic State; not scheduled evidence.",""])
    fence=chr(96)*3
    for key,title in (("parking_candidates","PARKED suffix candidates"),
                      ("parking_holds","Parking and closure holds"),
                      ("service_closed","SERVICE_CLOSED evidence contract"),
                      ("suffix_proposals","Approved Full to suffix proposals (5+)"),
                      ("weekly_hold_confirmed","Confirmed weekly HOLD availability"),
                      ("weekly_hold_pending","Unconfirmed weekly HOLD"),
                      ("official_endpoint_candidates","Official endpoint research"),
                      ("official_source_health","Source health"),
                      ("input_provenance","Input provenance")):
        rows=dossier.get(key,[])
        lines.extend(["## "+title+" ("+str(len(rows))+")" if isinstance(rows,list) else "## "+title,""])
        if isinstance(rows,list) and not rows:
            lines.extend(["None.",""])
            continue
        lines.extend([fence+"json",json.dumps(rows,sort_keys=True,ensure_ascii=True,indent=2).replace(chr(96),"\\u0060"),fence,""])
    report="\n".join(lines)
    if len(report.encode())>writer.MAX_REPORT_BYTES:
        raise ValueError("maintenance dossier exceeds report limit")
    return report


def workflow_identity(env=os.environ):
    base,run,attempt=env["GITHUB_SHA"],env["GITHUB_RUN_ID"],env["GITHUB_RUN_ATTEMPT"]
    rolling_sha=env["OFFICIAL_ROLLING_SHA"]
    if (not OID.fullmatch(base) or not re.fullmatch(r"[1-9][0-9]*",run)
            or not re.fullmatch(r"[1-9][0-9]*",attempt) or not re.fullmatch(r"[0-9a-f]{64}",rolling_sha)):
        raise ValueError("invalid maintenance workflow identity")
    return base,run,attempt,rolling_sha


def load_bound_dossier(args,*,base,run,attempt,official_rolling_sha,event,dat_decoder=None):
    """Shared read-only loader; production entrypoint checks actual main schedule."""
    from persist_domain_verification import bounded_batch
    from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('weekly_vpn_evidence_contract'); VERSION = _w4_m.VERSION
    receipt=json.loads((args.quarantine/"receipt.json").read_text())
    raw=(args.quarantine/"state.json").read_bytes()
    promotion=json.loads((args.promotion/"auto-promotion.json").read_text())
    official=json.loads(args.official.read_text())
    rolling=args.promotion/"maintenance-rolling.dat"
    state=read_state(raw)
    validate(state)
    if (receipt.get("receipt_version")!=2 or receipt.get("evidence_contract")!=VERSION
            or receipt.get("cycle_kind")!="daily" or receipt["event"]!=event or receipt["base"]!=base
            or str(receipt["run"])!=run or str(receipt["attempt"])!=attempt
            or sha256(raw).hexdigest()!=receipt["sha256"]
            or state["schema_version"]!=2 or state.get("daily_plan",{}).get("cycle_key")!=receipt["cycle"]
            or date.fromisoformat(receipt["cycle"]).isoformat()!=receipt["cycle"]
            or promotion.get("schema_version")!=1 or promotion["base_main"]!=base or promotion["source_sha"]!=base
            or str(promotion["source_run"])!=run or str(promotion["source_attempt"])!=attempt
            or promotion["cycle_key"]!=receipt["cycle"] or not OID.fullmatch(str(promotion["state_tip"]))
            or promotion["state_sha256"]!=digest(state)
            or promotion["rolling_sha256"]!=sha256(rolling.read_bytes()).hexdigest()):
        raise ValueError("unbound maintenance input")
    validate_official_input(official,base,run,attempt,event,official_rolling_sha,go_binary=dat_decoder)
    categories=parse_dat(rolling,go_binary=dat_decoder)
    if set(categories)!=CATEGORIES:
        raise ValueError("unexpected DAT category inventory")
    approved=approved_rules(Path("data/v11-approved-effective-ru.txt"))
    reviews=read_reviews(Path("data/v11-external-domain-review.tsv"))
    banned=maintenance_exclusions()
    assertions=load_assertions(Path("tests/routing_assertions.yaml"))
    golden=assertions["must_match_ru"]
    psl_hosts=known_names(state,categories,approved,reviews,official)|set(reviewed_weekly_holds())
    psl_hosts.update(row["rule"].split(":",1)[1] for row in promotion.get("suffix_proposals",[])
                     if isinstance(row,dict) and isinstance(row.get("rule"),str)
                     and row["rule"].startswith("domain:"))
    root_for,shared_zone=psl_resolvers(psl_hosts)
    def scope(hosts):
        if event!="schedule":
            raise ValueError("registry probes restricted to scheduled maintenance")
        return bounded_batch(hosts,budget=100,parking_scope=True)
    def children(host):
        if event!="schedule":
            raise ValueError("child probes restricted to scheduled maintenance")
        return dns_children(host)
    out=make_dossier(state,categories,approved,reviews,banned,promotion,official,receipt["cycle"],
        root_for=root_for,shared_zone=shared_zone,
        scope_checker=scope,
        child_checker=children,golden=golden,weekly_holds=reviewed_weekly_holds(),
        golden_forbidden=assertions["must_not_match_ru"],go_binary=dat_decoder)
    out["input_provenance"]={"base_main":base,"state_sha256":promotion["state_sha256"],
        "state_tip":promotion["state_tip"],"rolling_sha256":promotion["rolling_sha256"],
        "official_rolling_sha256":official["rolling_sha256"],"cycle":receipt["cycle"],
        "run_id":run,"attempt":attempt,"mode":"scheduled" if event=="schedule" else "read_only_pr_rehearsal"}
    return out


def load_dossier(args,*,dat_decoder=None):
    if os.environ.get("GITHUB_EVENT_NAME")!="schedule" or os.environ.get("GITHUB_REF")!="refs/heads/main":
        raise ValueError("maintenance generation requires main schedule")
    base,run,attempt,rolling_sha=workflow_identity()
    return load_bound_dossier(args,base=base,run=run,attempt=attempt,
                              official_rolling_sha=rolling_sha,event="schedule",dat_decoder=dat_decoder)


@contextmanager
def report_writer():
    settings=dict(BRANCH=BRANCH,BRANCH_REF=BRANCH_REF,REPORT=REPORT,TITLE=TITLE,
                  COMMIT_MESSAGE=MESSAGE,MARKER=MARKER)
    old={k:getattr(writer,k) for k in settings}
    try:
        for k,v in settings.items():
            setattr(writer,k,v)
        yield
    finally:
        for k,v in old.items():
            setattr(writer,k,v)


def body_for(report,repo_url,run_id,commit):
    header=(MARKER+"\n"
            "Manual maintenance review only; no routing or State change is authorized.\n\n"
            f"- [Workflow evidence]({repo_url}/actions/runs/{run_id})\n"
            f"- [Complete dossier]({repo_url}/blob/{commit}/{REPORT})\n\n")
    room=writer.MAX_BODY_CHARS-len(header)
    if len(report)>room:
        report=report[:room-100].rsplit("\n",1)[0]+"\n\nSee the full linked dossier for the remaining evidence."
    return header+report


def verify_existing_body(repo_url,pr,tip):
    links=re.findall(re.escape(repo_url)+r"/blob/([0-9a-f]{40})/"+re.escape(REPORT)+r"\)",pr["body"])
    if len(links)!=1:
        raise RuntimeError("maintenance report link missing or ambiguous")
    linked=links[0]
    if linked!=tip:
        writer.git("merge-base","--is-ancestor",linked,tip)
    report=writer.report_commit(linked)
    run_id=writer.original_run(linked)
    if not run_id or pr["body"].strip()!=body_for(report,repo_url,run_id,linked).strip():
        raise RuntimeError("maintenance draft body contains manual edits")
    return linked


def publish(path):
    if os.environ.get("GITHUB_REF")!="refs/heads/main" or os.environ.get("GITHUB_EVENT_NAME")!="schedule":
        raise RuntimeError("maintenance write is restricted to the main schedule")
    repo=os.environ["GITHUB_REPOSITORY"]
    base=os.environ["GITHUB_SHA"]
    run_id=os.environ["GITHUB_RUN_ID"]
    if not re.fullmatch(r"[\w.-]+/[\w.-]+",repo) or not OID.fullmatch(base) or not run_id.isdecimal():
        raise ValueError("invalid workflow identity")
    repo_url="https://github.com/"+repo
    with Path(path).open("rb") as stream:
        raw=stream.read(writer.MAX_REPORT_BYTES+1)
    if len(raw)>writer.MAX_REPORT_BYTES:
        raise ValueError("maintenance report too large")
    report=raw.decode("utf-8")
    if not report.startswith(HEADER) or "READ-ONLY REHEARSAL" in report:
        raise ValueError("invalid maintenance report or rehearsal artifact")
    with report_writer():
        if writer.remote_sha("refs/heads/main")!=base:
            raise RuntimeError("main advanced; report remains an artifact")
        pr=writer.lookup_pr(repo)
        tip=writer.remote_sha(BRANCH_REF)
        if pr and pr["headRefOid"]!=tip:
            raise RuntimeError("maintenance PR and branch out of sync")
        if tip:
            writer.remote("fetch","--no-tags","origin",BRANCH_REF)
            if writer.git("rev-parse","FETCH_HEAD")!=tip:
                raise RuntimeError("maintenance branch moved")
            writer.report_commit(tip)
        linked=verify_existing_body(repo_url,pr,tip) if pr else None
        commit=writer.update_branch(base,tip,report,run_id=run_id)
        if pr and linked==commit:
            return pr["url"]
        original=writer.original_run(commit)
        if original is None:
            raise RuntimeError("maintenance report lacks run provenance")
        return writer.finish_draft(repo,base,pr,commit,body_for(report,repo_url,original,commit))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="mode",required=True)
    generate=sub.add_parser("generate")
    for name in ("quarantine","promotion","official","output"):
        generate.add_argument(name,type=Path)
    generate.add_argument("--dat-decoder",type=Path)
    send=sub.add_parser("publish")
    send.add_argument("report",type=Path)
    args=p.parse_args()
    if args.mode=="generate":
        result=load_dossier(args,dat_decoder=args.dat_decoder.resolve() if args.dat_decoder is not None else None)
        args.output.mkdir(parents=True,exist_ok=True)
        atomic_text(args.output/"maintenance.json", json.dumps(result,sort_keys=True,indent=2)+"\n")
        atomic_text(args.output/"maintenance.md", markdown(result))
    else:
        print(publish(args.report))


if __name__=="__main__":
    main()
