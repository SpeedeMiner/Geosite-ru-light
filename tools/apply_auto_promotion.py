#!/usr/bin/env python3
"""Fail-closed stage-3 promotion planner and guarded two-ref transaction.

Default is dry-run. The state branch is data, never executable code.
"""
import argparse
from datetime import date, datetime, timedelta, timezone
from hashlib import sha256
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import subprocess
import shutil
import tempfile

from augment_weekly_vpn_plan import snapshot, excluded_names, read_reviews, forbidden, traffic_candidates
from build_geosite_srs import parse_dat
from check_domain_registration import registrable
from domain_verification_state import validate, published, public, verified_cycle, streak, reason_set
from persist_domain_verification import git,remote_sha,REF,STATE,BOT,MESSAGE,load_state
from routing_assertions import matches,load,CATEGORIES
from weekly_vpn_classify import SUCCESS,FAILURE,PROHIBITED,DEGRADED
import promotion_transaction_journal as journal
from retired_domains import (read as read_retirement_registry, PATH as RETIREMENT_PATH,
    validate as validate_retirement_registry, unique_pairs, restored as restore_registry_entry, retired_again)
from parking_retirement_plan import shadow_plan, sources_for
from parking_recovery import shadow_plan as recovery_shadow_plan
from parking_recovery_transaction import (KIND as RECOVERY_KIND, split_promotions, materialize as recovery_materialize,
    validate_operation as validate_recovery_operation, mark_recovered, applied_matches)
from parking_transaction import split_operations, prepare_registry, write_registry, mark_retired, materialize, validate_operation, KIND as PARKING_KIND

PROMOTE_CAP=50
EXCLUDE_CAP=20
SHA=re.compile(r"[0-9a-f]{64}")
OID=re.compile(r"[0-9a-f]{40}")
LOCAL="local/ru.txt"
APPROVED="data/v11-approved-effective-ru.txt"
UNREGISTERED="internal/ruunregistered/domains.go"
FULL_LOSSES="internal/ruunregistered/full_losses.go"
RECEIPT_DIR="data/auto-promotion-receipts"
MAIN="refs/heads/main"

def canonical(data):
    return json.dumps(data,sort_keys=True,ensure_ascii=True,separators=(",",":")).encode()

def digest(data):
    return sha256(canonical(data)).hexdigest()

def registration_proof(host,row,week,*,daily=False):
    reg=row.get("registration") or {}
    if (row.get("registration_pending") or row.get("registration_checked_cycle" if daily else "registration_checked_week")!=week or
            reg.get("status")!="unregistered" or reg.get("registrable_domain")!=host):
        return False
    dns=reg.get("dns") or {}
    answers=[x for x in dns.get("answers",[]) if x.get("aa") is True and x.get("parent_soa") is True
             and x.get("rcode")=="NXDOMAIN" and public(x.get("ip")) and x.get("ns")]
    if dns.get("status")!="absent" or len({a["ip"] for a in answers})<2 or len({a["ns"] for a in answers})<2:
        return False
    rdap=reg.get("rdap") or {}
    whois=reg.get("whois") or {}
    return ((rdap.get("status")=="absent" and rdap.get("http")==404 and str(rdap.get("url","")).startswith("https://"))
            or (rdap.get("status")=="no_bootstrap" and whois.get("status")=="absent" and bool(whois.get("server"))))

def overlaps(root,categories,reviews,banned):
    for cat,rules in categories.items():
        if cat=="RU":
            continue
        if matches(root,rules) or any(h.endswith("."+root) for v in rules.values() for h in v):
            return True
    return any(h==root or h.endswith("."+root) or root.endswith("."+h)
               for h in banned|{h for h,status in reviews.items() if status in {"hold","reject"}})

def proposals(full,categories,reviews,banned,root_for):
    groups={}
    for host in sorted(full):
        root=root_for(host)
        if root and root!=host:
            groups.setdefault(root,[]).append(host)
    return [{"rule":"domain:"+root,"full_hosts":hosts,"decision":"manual_review_only"}
            for root,hosts in sorted(groups.items())
            if len(hosts)>=5 and not overlaps(root,categories,reviews,banned)]

def plan(state,categories,reviews,banned,seeds,traffic,week,*,root_for=registrable,golden=(),daily=False):
    validate(state)
    if set(categories)!=CATEGORIES:
        raise ValueError("promotion requires 18-category published baseline")
    if not daily and date.fromisoformat(week).weekday()!=0:
        raise ValueError("invalid promotion week")
    full=set(categories["RU"].get("domain",[]))
    roots=set(categories["RU"].get("domain_suffix",[]))
    adds=[];removes=[];holds=[]
    for host,row in sorted(state["domains"].items()):
        status=row["quarantine_status"]
        if status not in {"ready_for_promotion","ready_for_unregistered_exclusion"}:
            continue
        if row.get("cycle_key" if daily else "last_week_key")!=week:
            holds.append({"host":host,"reason":"stale_cycle"});continue
        if forbidden(host,categories,reviews,banned):
            holds.append({"host":host,"reason":"policy_or_protected_conflict"});continue
        if status=="ready_for_promotion":
            if row.get("last_status") in PROHIBITED or row.get("last_status")==DEGRADED:
                holds.append({"host":host,"reason":"prohibited_or_degraded_evidence"});continue
            cycles=streak(row,"success_receipts",2,1 if daily else 7,SUCCESS,True,daily=daily)
            if row["consecutive_success_cycles"]<2 or row["last_status"] not in SUCCESS or published(row) or not cycles:
                holds.append({"host":host,"reason":"missing_two_verified_success_receipts"});continue
            reasons=reason_set(host,cycles[0],row["source"],seeds,traffic)&reason_set(host,cycles[1],row["source"],seeds,traffic)
            if not reasons:
                holds.append({"host":host,"reason":"no_consistent_DIRECT_reason"});continue
            if matches(host,categories["RU"]):
                holds.append({"host":host,"reason":"already_covered_or_pending_reconciliation"});continue
            adds.append({"host":host,"rule":"full:"+host,"reasons":sorted(reasons),
                         "state_row_sha256":digest(row),"cycles":cycles})
        else:
            cycles=streak(row,"failure_receipts",4 if daily else 3,9 if daily else 63,FAILURE,False,daily=daily)
            kind=row["rule_type"]
            if (not published(row) or row["consecutive_failure_cycles"]<3 or
                    row["last_status"]!="UNREGISTERED" or not cycles or root_for(host)!=host or not registration_proof(host,row,week,daily=daily)):
                holds.append({"host":host,"reason":"missing_three_cycles_or_registry_proof"});continue
            if ((kind=="full:" and host not in full) or (kind=="domain:" and host not in roots) or
                    any(x!=host and x.endswith("."+host) for x in full|roots) or
                    any(host==x or (kind=="domain:" and x.endswith("."+host)) for x in golden)):
                holds.append({"host":host,"reason":"exclusion_not_exact_or_golden_conflict"});continue
            if any(host.endswith("."+x) for x in roots):
                holds.append({"host":host,"reason":"exclusion_has_covering_parent"});continue
            removes.append({"host":host,"rule":kind+host,"state_row_sha256":digest(row),
                            "cycles":cycles,"registration":row["registration"]})
    after=(full|{x["host"] for x in adds})-{x["host"] for x in removes}
    return {"schema_version":1,("cycle_key" if daily else "week_key"):week,"promotions":adds,"exclusions":removes,
            "holds":holds,"suffix_proposals":proposals(after,categories,reviews,banned,root_for),
            "blocked_by_cap":len(adds)>PROMOTE_CAP or len(removes)>EXCLUDE_CAP}

def report_text(receipt):
    lines=["# Auto-promotion review","",
           f"Safety cap exceeded: {receipt['blocked_by_cap']}",
           f"Exact additions: {len(receipt['promotions'])}; exclusions: {len(receipt['exclusions'])}","",
           "| Proposed operation | Rule | Evidence |","|---|---|---|"]
    for row in receipt["promotions"]:
        lines.append(f"| Add | {row['rule']} | {', '.join(row['reasons'])} |")
    for row in receipt["exclusions"]:
        evidence="Parking receipts + DNS/RDAP scope" if row.get("kind")==PARKING_KIND else "Independent cycles + DNS and registry"
        lines.append(f"| Exclude | {row['rule']} | {evidence} |")
    lines.extend(["","## Suffix proposals — never automatic"])
    for row in receipt["suffix_proposals"]:
        lines.append(f"- {row['rule']}: {len(row['full_hosts'])} full hosts")
    lines.extend(["","## Held"])
    for row in receipt["holds"]:
        lines.append(f"- {row['host']}: {row['reason']}")
    validation=receipt.get("parking_validation")
    if validation:
        lines.extend(["","## Parking validation mode",f"- Mode: {validation['mode']}",
                      f"- Current scheduled evidence: {validation['scheduled_evidence_ready']}",
                      "- Production parking authorization: false"])
        if validation["mode"]=="validate":
            lines.append("- All operations are dry-run during this validation cycle.")
    recovery=receipt.get("parking_recovery_shadow")
    if recovery is not None:
        lines.extend(["","## Parking recovery — shadow only (no authorization)"])
        for row in recovery["proposals"]:
            lines.append(f"- Candidate {row['rule']}: {row['decision']}")
        for row in recovery["holds"]:
            lines.append(f"- Held {row['host']}: {row['reason']}")
    shadow=receipt.get("parking_retirement_shadow")
    if shadow is not None:
        lines.extend(["","## Parking retirement — shadow only (no authorization)"])
        for row in shadow["proposals"]:
            lines.append(f"- Candidate {row['rule']}: {row['decision']}")
        for row in shadow["holds"]:
            lines.append(f"- Held {row['host']}: {row['reason']}")
    return "\n".join(lines)+"\n"

def edit_list(path,adds,removes):
    names={x["host"] for x in adds+removes}
    def host(line):
        value=line.split("#",1)[0].strip().lower()
        for prefix in ("domain:","full:","domain-suffix,","domain-full,"):
            if value.startswith(prefix):
                value=value[len(prefix):].strip();break
        return value
    old=path.read_text()
    lines=[l for l in old.splitlines() if host(l) not in names]
    if adds:
        lines+=["","# Verified automatic exact additions"]+[x["rule"] for x in adds]
    path.write_text("\n".join(lines).rstrip()+"\n")

def mutation_paths(receipt):
    parking,unregistered=split_operations(receipt["exclusions"])
    paths={LOCAL,APPROVED}
    if unregistered: paths.update({UNREGISTERED,FULL_LOSSES})
    recoveries,_=split_promotions(receipt["promotions"])
    if parking or recoveries: paths.add(str(RETIREMENT_PATH))
    return paths

def apply_files(root,receipt):
    if receipt["blocked_by_cap"]:
        raise ValueError("safety cap exceeded")
    adds,removes=receipt["promotions"],receipt["exclusions"]
    parking,unregistered=split_operations(removes)
    names=[op["host"] for op in adds+removes]
    if len(set(names))!=len(names):
        raise ValueError("duplicate transaction operations")
    recoveries,_=split_promotions(adds)
    reg=prepare_registry(root,parking,receipt.get("cycle_key"),recoveries)
    edit_list(root/LOCAL,adds,removes)
    edit_list(root/APPROVED,adds,removes)
    write_registry(root,reg)
    if unregistered:
        path=root/UNREGISTERED
        def append_names(text,anchor,names):
            before,body=text.split(anchor,1)
            entries,after=body.split("}\n",1)
            old=re.findall(r'^\s*"([^"]+)",\s*$',entries,re.M)
            if len(old)!=len([l for l in entries.splitlines() if l.strip()]):
                raise ValueError("unexpected exclusion registry format")
            values=sorted(set(old)|set(names))
            return before+anchor+"".join('\t"'+h+'",\n' for h in values)+"}\n"+after
        text=append_names(path.read_text(),"var domains = [...]string{\n",[x["host"] for x in unregistered])
        path.write_text(text)
        typed=root/FULL_LOSSES
        typed.write_text(append_names(typed.read_text(),"var autoVerifiedFullLosses = [...]string{\n",
                         [x["host"] for x in unregistered if x["rule"].startswith("full:")]))

def trusted():
    return (os.environ.get("GITHUB_REF")=="refs/heads/main" and
            os.environ.get("GITHUB_EVENT_NAME") in {"schedule","workflow_dispatch"})

def parking_mode(value):
    mode=value or "shadow"
    if mode not in {"shadow","validate"}:
        raise ValueError("parking apply is not enabled; use shadow or validate")
    return mode

def effective_mode(value,event,ref,evidence_ready=True,*,parking="shadow"):
    # A validate cycle is an explicit all-operations dry-run. It cannot
    # publish ordinary promotions while validating parking in another tree.
    if parking_mode(parking)=="validate":
        return "dry-run"
    return ("apply" if value=="apply" and ref==MAIN and
            event in {"schedule","workflow_dispatch"} and evidence_ready else "dry-run")

def parking_validation_ready(mode,event,ref,evidence_ready):
    return parking_mode(mode)=="validate" and event=="schedule" and ref==MAIN and evidence_ready is True

def reconcile_receipts(base,state):
    """Check every committed receipt before choosing candidates, even no-op.

    A newer quarantine tip must not hide a partially committed older plan.
    Applied rows are terminal and retain their exact main commit identity.
    """
    usage={}
    from parking_monitor import historical_row
    recovery_events={}; generations={}; seen_retirement_ids=set(); seen_archived_promotions=set()
    paths=git("ls-tree","-r","--name-only",base,"--",RECEIPT_DIR).splitlines()
    for path in paths:
        if not re.fullmatch(re.escape(RECEIPT_DIR)+r"/[0-9a-f]{40}\.json",path):
            raise ValueError("unexpected promotion receipt path; manual reconciliation required")
        record=json.loads(git("show",base+":"+path))
        tip=Path(path).stem
        commit=git("log","-1","--format=%H",base,"--",path)
        if (record.get("schema_version")!=1 or record.get("state_tip")!=tip or
                record.get("dry_run") is not False or record.get("validation")!="full_build_and_semantic_gate_passed"
                or not SHA.fullmatch(str(record.get("validated_dat_sha256",""))) or not OID.fullmatch(commit)):
            raise ValueError("invalid main promotion receipt; manual reconciliation required: "+path)
        key_date=record.get("cycle_key") or record.get("week_key")
        date.fromisoformat(key_date)
        counts=usage.setdefault(key_date,{"promotions":0,"exclusions":0})
        split_promotions(record["promotions"])
        split_operations(record["exclusions"])
        for key,status in (("promotions","promoted"),("exclusions","excluded")):
            counts[key]+=len(record[key])
            for op in record[key]:
                row=state["domains"].get(op["host"],{})
                if key=="promotions" and op.get("kind")==RECOVERY_KIND:
                    if not applied_matches(state,op,commit) or op["operation_id"] in recovery_events:
                        raise ValueError("incomplete or duplicate main -> state recovery: "+path+" "+op["host"])
                    recovery_events[op["operation_id"]]=(op["host"],op["recovery_event"])
                    continue
                if key=="promotions" and op["host"] in state.get("promotion_archive",{}):
                    row=state["promotion_archive"][op["host"]]
                    if op["host"] in seen_archived_promotions:
                        raise ValueError("duplicate archived promotion receipt")
                    seen_archived_promotions.add(op["host"])
                if key=="exclusions" and op.get("kind")==PARKING_KIND:
                    row=historical_row(state,op["host"],op["registry_entry"]["operation_id"])
                if row.get("quarantine_status")!=status or row.get("applied_commit")!=commit:
                    raise ValueError("incomplete main -> state promotion; manual reconciliation required: "+path+" "+op["host"])
                if key=="exclusions" and op.get("kind")==PARKING_KIND:
                    h=op["host"]; entry=op["registry_entry"]
                    oid=entry["operation_id"]
                    if oid in seen_retirement_ids or row.get("retirement_operation_id")!=oid or row.get("domain")!=h:
                        raise ValueError("duplicate or mismatched historical retirement")
                    seen_retirement_ids.add(oid)
                    generations.setdefault(h,[]).append(entry)
    # Reconstruct the complete registry from committed, reconciled operations.
    # Git path order is not chronological; resolve recoveries only after all retirements.
    expected=dict(schema_version=1,domains={})
    used_recoveries=set()
    for h,entries in sorted(generations.items()):
        for entry in sorted(entries,key=lambda e:e["excluded_on"]):
            expected=retired_again(expected,h,entry)
            oid=entry["operation_id"]
            if oid in recovery_events:
                owner,event=recovery_events[oid]
                if owner!=h: raise ValueError("recovery host mismatch")
                expected=restore_registry_entry(expected,h,event)
                used_recoveries.add(oid)
    if set(state.get("recovery_applied",{}))!=set(recovery_events) or used_recoveries!=set(recovery_events):
        raise ValueError("orphan recovery State history")
    if seen_archived_promotions!=set(state.get("promotion_archive",{})):
        raise ValueError("orphan ordinary promotion archive")
    observed={r["retirement_operation_id"] for r in state["domains"].values() if r.get("retirement_operation_id")}
    if observed & set(state.get("retirement_archive",{})) or observed|set(state.get("retirement_archive",{}))!=seen_retirement_ids:
        raise ValueError("orphan retirement State history")
    if git("ls-tree",base,"--",str(RETIREMENT_PATH)):
        actual=validate_retirement_registry(json.loads(journal.regular_blob(base,str(RETIREMENT_PATH)),object_pairs_hook=unique_pairs))
        if actual!=expected:
            raise ValueError("retirement registry diverges from committed history")
    elif generations:
        raise ValueError("missing historical retirement registry")
    return usage

def state_commit(tip,state):
    load_state(tip,existing_branch=True)
    from domain_verification_codec import serialize_configured
    with tempfile.TemporaryDirectory(prefix="geosite-promotion-index-") as d:
        env=dict(os.environ,GIT_INDEX_FILE=str(Path(d)/"index"),
                 GIT_AUTHOR_NAME="github-actions[bot]",GIT_AUTHOR_EMAIL=BOT,
                 GIT_COMMITTER_NAME="github-actions[bot]",GIT_COMMITTER_EMAIL=BOT)
        git("read-tree",tip,env=env)
        blob=git("hash-object","-w","--stdin",input_text=serialize_configured(state).decode("utf-8"),env=env)
        git("update-index","--add","--cacheinfo",f"100644,{blob},{STATE}",env=env)
        tree=git("write-tree",env=env)
        commit=git("commit-tree",tree,"-p",tip,"-m",MESSAGE,env=env)
    if git("diff","--name-only",tip,commit)!=STATE:
        raise ValueError("state update changed unexpected files")
    return commit

def mark_applied(state,receipt,commit):
    updated=json.loads(json.dumps(state))
    for key,status in (("promotions","promoted"),("exclusions","excluded")):
        for item in receipt[key]:
            row=updated["domains"][item["host"]]
            if key=="promotions" and item.get("kind")==RECOVERY_KIND:
                mark_recovered(updated,item,receipt.get("cycle_key"),commit,datetime.now(timezone.utc).isoformat(),base_main=receipt.get("base_main"))
                continue
            if digest(row)!=item["state_row_sha256"]:
                raise ValueError("state evidence changed before marking")
            if key=="exclusions" and item.get("kind")==PARKING_KIND:
                mark_retired(row,item,receipt.get("cycle_key"),base_main=receipt.get("base_main"))
            row.update(quarantine_status=status,applied_commit=commit,
                       applied_at=datetime.now(timezone.utc).isoformat())
    return validate(updated)

def command(args,cwd,env,timeout=300):
    subprocess.run(args,cwd=cwd,env=env,check=True,timeout=timeout)

def validation_test_env(env):
    """Keep fixture tests independent of the production build/publication context."""
    test_env = env.copy()
    production_keys = {
        "INPUT_FILE", "OUTPUT_FILE", "OUTPUT_SHA_FILE", "CATEGORY_FILE",
        "HYDRA_APPEND_FILE", "NEW_SOURCES_REPORT_FILE", "RU_APPROVED_MANIFEST",
        "RU_REVIEW_DECISIONS", "RU_SUPPRESSED_ROOTS_REPORT", "MIN_RU_RULES",
        "W1ZARDZ_RU_DIRECT_URL", "KYORESUAS_RU_STANDARD_URL", "DAVOYAN_LEGACY_URL",
        "FULL_WEEKLY_RUN", "WEEKLY_CYCLE_DATE", "PROMOTION_EVIDENCE_READY",
        "AUTOPROMOTION_MODE", "AUTOPARKING_MODE", "LIVE_SOURCES_FRESH",
        "CANDIDATE_SHA", "ROLLING_SHA", "BUNDLE_SHA", "RECOVERY_SHA",
    }
    for key in tuple(test_env):
        if (key in production_keys or
                key.startswith(("GEOSITE_", "NUMBERED_", "RELEASE_FLOOR_")) or
                key.endswith(("_INPUT_FILE", "_GEOSITE_URL", "_GEOSITE_SHA_URL"))):
            test_env.pop(key)
    return test_env


def validate_build(root,rolling,floor,manifest,*,require_durable=False):
    env=dict(os.environ, GOWORK="off", GOTOOLCHAIN="local",
             RU_APPROVED_MANIFEST=str(root/APPROVED),RU_SUPPRESSED_ROOTS_REPORT="geosite_RU_suppressed_roots.tsv",
             GEOSITE_ROUTING_ASSERTIONS=str(root/"tests/routing_assertions.yaml"))
    # Relative output paths belong to the isolated worktree, never the runner's
    # production artifacts. Lock materialization uses the configured sources.
    env["OUTPUT_FILE"]="geosite_RU.dat"
    env["CATEGORY_FILE"]="geosite_RU_categories.txt"
    env["HYDRA_APPEND_FILE"]="geosite_RU_hydra_appended_categories.txt"
    env["NEW_SOURCES_REPORT_FILE"]="geosite_RU_new_sources.txt"
    args=["python3","tools/locked_geosite_inputs.py","prepare-reviewed"]
    if require_durable:
        args.append("--require-durable")
    command(["go","build","-o",".promotion-delta","./tools/geosite-delta"],root,env)
    command(args,root,dict(env, GEOSITE_INPUT_DELTA=str((root/".promotion-delta").resolve())),600)
    test_env = validation_test_env(env)
    command(["python3","-m","unittest","discover","-s","tools","-p","test_*.py"],root,test_env)
    command(["go","test","./..."],root,test_env)
    command(["go","test","-mod=readonly","./..."],root/"tools/utls-probe",test_env)
    command(["go","build","-o",".promotion-filter","./tools/ru-geosite-filter"],root,env)
    command(["bash","tools/build_geosite_dat.sh","./.promotion-filter"],root,
            dict(env, GEOSITE_CATEGORY_DELTA=str((root/".promotion-delta").resolve())))
    command(["./.promotion-delta","release-check",str(rolling),str(floor),"geosite_RU.dat",
             "promotion-semantic.md",APPROVED,"data/v11-external-domain-review.tsv"],root,env)
    command(["./.promotion-delta","promotion-check",str(rolling),"geosite_RU.dat",str(manifest)],root,env)
    command(["./.promotion-delta","dat-assertions","--dat","geosite_RU.dat"],root,env)
    command(["bash","tools/build_geosite_srs.sh","--delta","./.promotion-delta","--dat","geosite_RU.dat"],root,env)
    command(["bash","tools/build_geosite_mrs.sh","--delta","./.promotion-delta","--dat","geosite_RU.dat"],root,env)
    return sha256((root/"geosite_RU.dat").read_bytes()).hexdigest()

def seal_bundle(root,output,expected):
    """Preserve exact validated bytes, with the same order as normal publish."""
    from verify_geosite_distribution import manifest
    dat=root/"geosite_RU.dat"
    if sha256(dat.read_bytes()).hexdigest()!=expected:
        raise ValueError("validated DAT changed before sealing")
    (root/"geosite_RU.dat.sha256sum").write_text(expected+"  geosite_RU.dat\n")
    names=["geosite_RU.dat","geosite_RU.dat.sha256sum","geosite_RU_categories.txt",
           "geosite_RU_hydra_appended_categories.txt","geosite_RU_new_sources.txt"]
    for fmt in ("srs","mrs"):
        names+=subprocess.check_output(["./.promotion-delta","format-verify-assets","--format",fmt,
                                        "--dat","geosite_RU.dat"],cwd=root,text=True,timeout=30).splitlines()
    bundle=output/"validated-bundle"
    bundle.mkdir()
    for name in names:
        if not re.fullmatch(r"geosite_[A-Za-z0-9_.-]+",name):
            raise ValueError("unexpected bundle asset")
        src=root/name
        if not src.is_file() or src.is_symlink() or not src.stat().st_size:
            raise ValueError("missing or invalid bundle asset "+name)
        shutil.copyfile(src,bundle/name)
    seal=bundle/"release-bundle.sha256sum"
    seal.write_text("".join(sha256((bundle/name).read_bytes()).hexdigest()+"  "+name+"\n" for name in names))
    checksum=sha256(seal.read_bytes()).hexdigest()
    manifest(seal,checksum)
    return checksum

def publish_validated(work,output,receipt,commit):
    """GITHUB_TOKEN pushes do not trigger push workflows. Publish here."""
    if not trusted() or remote_sha(MAIN)!=commit or remote_sha(REF)!=receipt["applied_state_commit"]:
        raise ValueError("refs changed before promotion publication")
    bundle=output/"validated-bundle"
    env=dict(os.environ,GITHUB_SHA=commit,CANDIDATE_SHA=receipt["validated_dat_sha256"],
             BUNDLE_SHA=receipt["validated_bundle_sha256"],ROLLING_SHA=receipt["rolling_sha256"],
             GEOSITE_ROLLING_ONLY="true",GEOSITE_PROMOTION_TRANSACTION=receipt["transaction_id"])
    command(["bash","tools/publish_geosite_release.sh",str(bundle)],work,env,timeout=900)

def validate_saved_state(state, tip, cycle):
    """Manual dispatch has no fresh VPN job: require a current daily snapshot."""
    if not tip or not OID.fullmatch(str(tip)):
        raise ValueError("manual promotion requires an existing state branch")
    if not isinstance(state, dict) or type(state.get("schema_version")) is not int or state["schema_version"] != 2:
        raise ValueError("manual promotion requires state schema_version 2")
    try:
        validate(state)
        lock = state["daily_plan"]
        key = lock["cycle_key"]
        if not isinstance(key, str) or date.fromisoformat(key).isoformat() != key:
            raise ValueError("invalid daily cycle")
        if key != cycle:
            raise ValueError("saved state is not from the current UTC cycle")
        for host, row in state["domains"].items():
            key = row.get("cycle_key")
            if key is not None:
                from domain_verification_state import utc_time
                day = date.fromisoformat(key)
                if (day.isoformat() != key or day > date.fromisoformat(cycle)
                        or utc_time(row["last_checked_at"]).date() != day):
                    raise ValueError("invalid saved cycle for " + host)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("invalid saved daily state") from exc


def execute(rolling,floor,output,apply=False,*,dat_decoder=None):
    from weekly_run import manual_full
    selected_parking_mode=parking_mode(os.getenv("AUTOPARKING_MODE"))
    if apply and selected_parking_mode=="validate":
        raise ValueError("parking validation requires an all-operations dry-run")
    if apply and (not trusted() or manual_full()):
        raise ValueError("PR and other refs are dry-run only")
    state,tip=snapshot()
    now=datetime.now(timezone.utc).date()
    week=os.environ.get("WEEKLY_CYCLE_DATE") or now.isoformat()
    if os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch" and not manual_full():
        if week != now.isoformat():
            raise ValueError("manual promotion cannot override the current UTC cycle")
        validate_saved_state(state,tip,week)
    if apply and tip:
        load_state(tip,existing_branch=True)
    if apply:
        journal.require_idle()
    base=remote_sha(MAIN)
    if trusted() and base!=os.environ.get("GITHUB_SHA"):
        raise ValueError("main changed since workflow start")
    usage=reconcile_receipts(base,state)
    root=Path.cwd()
    from discover_corporate_domains import load_seeds
    seeds={h for _,h in load_seeds(root/"data/corporate_discovery_seeds.tsv")}
    categories=parse_dat(rolling,go_binary=dat_decoder)
    receipt=plan(state,categories,read_reviews(root/"data/v11-external-domain-review.tsv"),
                 excluded_names(root),seeds,traffic_candidates(root),week,
                 golden=load(root/"tests/routing_assertions.yaml")["must_match_ru"],daily=True)
    # Shadow report only: these proposals never enter receipt["exclusions"].
    if (root/RETIREMENT_PATH).is_file():
        registry=read_retirement_registry(root/RETIREMENT_PATH)
        receipt["parking_recovery_shadow"]=recovery_shadow_plan(registry,state,categories,
            read_reviews(root/"data/v11-external-domain-review.tsv"),excluded_names(root),week,
            seeds=seeds,traffic=traffic_candidates(root))
        receipt["parking_retirement_shadow"]=shadow_plan(state,categories,
            read_reviews(root/"data/v11-external-domain-review.tsv"),excluded_names(root),
            registry,week,
            golden=load(root/"tests/routing_assertions.yaml")["must_match_ru"],
            root_for=registrable,sources=lambda host:sources_for(root,host))
    # Production activation intentionally prohibited until recovery and fault
    # acceptance. The new path can be tested using an isolated dry-run.
    ready=parking_validation_ready(selected_parking_mode,os.environ.get("GITHUB_EVENT_NAME"),
                                  os.environ.get("GITHUB_REF"),os.environ.get("PROMOTION_EVIDENCE_READY")=="true")
    receipt["parking_validation"]=dict(mode=selected_parking_mode,scheduled_evidence_ready=ready,
                                       production_authorization=False)
    if ready and not apply:
        for candidate in receipt.get("parking_retirement_shadow",{}).get("proposals",[]):
            op=materialize(candidate)
            validate_operation(op,state["domains"][op["host"]],week,base_main=base)
            receipt["exclusions"].append(op)
        for candidate in receipt.get("parking_recovery_shadow",{}).get("proposals",[]):
            op=recovery_materialize(candidate,state,registry["domains"][candidate["host"]])
            validate_recovery_operation(op,state,week,base_main=base,seeds=seeds,traffic=traffic_candidates(root))
            receipt["promotions"].append(op)
    consumed=usage.get(week,{"promotions":0,"exclusions":0})
    receipt["previous_cycle_usage"]=consumed
    receipt["blocked_by_cap"]=bool(receipt["blocked_by_cap"] or
        len(receipt["promotions"])+consumed["promotions"]>PROMOTE_CAP or
        len(receipt["exclusions"])+consumed["exclusions"]>EXCLUDE_CAP)
    receipt.update(base_main=base,state_tip=tip,state_sha256=digest(state),
                   rolling_sha256=sha256(rolling.read_bytes()).hexdigest(),dry_run=not apply)
    output.mkdir(parents=True,exist_ok=True)
    report=output/"auto-promotion.json"
    summary=output/"auto-promotion.md"
    def save():
        from pipeline_telemetry import Counters
        from discovery_shadow import shadow_candidates
        # Deliberately report-only: do not put shadow rows into the receipt
        # used for authorization, transaction hashes, caps or mutation paths.
        shadow = shadow_candidates(state, week, receipt["promotions"])
        report.write_text(json.dumps(dict(receipt,shadow_candidates=shadow,operation_counts=Counters().snapshot(),
                                          source_run=os.getenv("GITHUB_RUN_ID"),source_sha=os.getenv("GITHUB_SHA"),
                                          source_attempt=os.getenv("GITHUB_RUN_ATTEMPT")),sort_keys=True,indent=2)+"\n")
        summary.write_text(report_text(receipt))
    save()
    if receipt["blocked_by_cap"]:
        if apply:
            from publish_weekly_review import publish_promotion_cap
            publish_promotion_cap(summary,base)
        return
    if not receipt["promotions"] and not receipt["exclusions"]:
        from fetch_geosite_sources import diagnostic
        diagnostic(dict(name="promotion", revision=base), "promotion_plan", "no_eligible_promotion", mode="promotion")
        print("AUTO_PROMOTION no eligible changes; no refs written")
        return
    if not tip:
        from fetch_geosite_sources import diagnostic
        diagnostic(dict(name="promotion", revision=base), "promotion_validation",
                   "eligible_promotion_validation_failed", mode="promotion")
        raise ValueError("nonempty plan without state tip")
    with tempfile.TemporaryDirectory(prefix="geosite-promotion-worktree-") as directory:
        work=Path(directory)/"checkout"
        git("worktree","add","--detach",str(work),base)
        try:
            try:
                apply_files(work,receipt)
                path=work/RECEIPT_DIR/(tip+".json")
                if path.exists():
                    raise ValueError("promotion receipt already exists; reconcile main and state before retry")
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
                receipt["validated_dat_sha256"]=validate_build(work,rolling,floor,path)
                receipt["validated_bundle_sha256"]=seal_bundle(work,output,receipt["validated_dat_sha256"])
            except Exception:
                from fetch_geosite_sources import diagnostic
                diagnostic(dict(name="promotion", revision=base), "promotion_validation",
                           "eligible_promotion_validation_failed", mode="promotion")
                raise
            receipt["validation"]="full_build_and_semantic_gate_passed"
            path.write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
            save()
            if not apply:
                print("AUTO_PROMOTION dry-run validated; no refs written")
                return
            if not trusted() or remote_sha(MAIN)!=base or remote_sha(REF)!=tip:
                raise ValueError("refs changed before validated commit")
            expected=mutation_paths(receipt)|{str(path.relative_to(work))}
            # Stage only known paths, then verify the complete staged diff.
            def wg(*args,env=None):
                return subprocess.check_output(["git","-C",str(work),*args],env=env,text=True).strip()
            wg("add","--",*sorted(expected))
            actual=set(wg("diff","--cached","--name-only").splitlines())
            if not actual<=expected or str(path.relative_to(work)) not in actual:
                raise ValueError("unexpected promotion staged diff")
            env=dict(os.environ,GIT_AUTHOR_NAME="github-actions[bot]",GIT_AUTHOR_EMAIL=BOT,
                     GIT_COMMITTER_NAME="github-actions[bot]",GIT_COMMITTER_EMAIL=BOT)
            wg("commit","-m","chore: apply verified domain promotion "+tip[:12],env=env)
            commit=wg("rev-parse","HEAD")
            receipt["applied_commit"]=commit
            save()
            state_sha=state_commit(tip,mark_applied(state,receipt,commit))
            release_baseline=journal.capture_baseline(receipt["rolling_sha256"])
            descriptor=dict(schema_version=2,phase="PREPARED",base_main=base,base_state=tip,
                            release_baseline=release_baseline,
                            target_main=commit,target_state=state_sha,
                            bundle_sha256=receipt["validated_bundle_sha256"],
                            dat_sha256=receipt["validated_dat_sha256"],
                            rolling_sha256=receipt["rolling_sha256"],
                            floor_sha256=sha256(floor.read_bytes()).hexdigest(),
                            receipt_sha256=sha256(path.read_bytes()).hexdigest(),
                            cycle=receipt.get("cycle_key") or receipt.get("week_key"),
                            run_id=os.environ["GITHUB_RUN_ID"],
                            run_attempt=os.environ["GITHUB_RUN_ATTEMPT"],
                            event=os.environ["GITHUB_EVENT_NAME"])
            bundle=output/"validated-bundle"
            tx,journal_commit=journal.persist_prepared(descriptor,bundle,activate=True)
            receipt.update(transaction_id=tx,journal_commit=journal_commit,publication="pending")
            save()
            receipt["applied_commit"],receipt["applied_state_commit"]=journal.apply_active(tx)
            save()
            publish_validated(work,output,receipt,commit)
            receipt["completion_commit"]=journal.complete_active(tx,bundle)
            receipt["publication"]="verified"
            save()
            print("AUTO_PROMOTION applied and delivered "+commit)
        finally:
            git("worktree","remove","--force",str(work))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("rolling",type=Path);p.add_argument("floor",type=Path);p.add_argument("output",type=Path)
    p.add_argument("--dat-decoder",type=Path)
    modes=p.add_mutually_exclusive_group()
    modes.add_argument("--dry-run",action="store_true");modes.add_argument("--apply",action="store_true")
    a=p.parse_args()
    mode=effective_mode(os.getenv("AUTOPROMOTION_MODE"),os.getenv("GITHUB_EVENT_NAME"),
                        os.getenv("GITHUB_REF"),os.getenv("PROMOTION_EVIDENCE_READY")=="true",
                        parking=os.getenv("AUTOPARKING_MODE"))
    if a.apply and mode!="apply":
        raise ValueError("explicit apply denied by repository variable, event, ref or evidence gate")
    print("AUTO_PROMOTION mode="+("dry-run" if a.dry_run else mode))
    execute(a.rolling.resolve(),a.floor.resolve(),a.output.resolve(),not a.dry_run and mode=="apply",
            dat_decoder=a.dat_decoder.resolve() if a.dat_decoder is not None else None)
