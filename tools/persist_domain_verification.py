#!/usr/bin/env python3
"""Persist only state in a bot-owned fast-forward branch, from main schedule."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import sys
from datetime import date, datetime, timezone
from weekly_vpn_evidence_contract import VERSION as EVIDENCE_VERSION, omitted_targets, validate_identity
from domain_verification_state import update, validate, report_text, empty, REGISTRATION_DOMAIN_TIMEOUT, REGISTRATION_BUDGET
from weekly_run import weekly_context, manual_full
from domain_verification_codec import read_state, parse, MAX_BYTES, serialize_configured, configured_storage

REF="refs/heads/automation/domain-verification-state"
STATE="data/domain-verification-state.json"
MESSAGE="chore: record weekly domain verification state"
BOT="41898282+github-actions[bot]@users.noreply.github.com"

def git(*args,env=None,input_text=None,remote=False,missing=False):
    command=["git"]
    if remote:
        command+=["-c","credential.helper=","-c","credential.helper=!gh auth git-credential"]
    result=subprocess.run(command+list(args),env=env,input=input_text,text=True,capture_output=True,timeout=30)
    if missing and result.returncode==2:
        return ""
    if result.returncode:
        raise RuntimeError("git "+args[0]+" failed ("+str(result.returncode)+")")
    return result.stdout.strip()

def remote_sha(ref):
    value=git("ls-remote","--exit-code","--refs","origin",ref,remote=True,missing=True)
    if not value:
        return None
    sha,actual=value.split("\t")
    if actual!=ref or not re.fullmatch("[a-f0-9]{40}",sha):
        raise ValueError("invalid remote ref")
    return sha

def context(report):
    if (not weekly_context() or report.get("event")!=os.environ.get("GITHUB_EVENT_NAME")
            or bool(report.get("full_weekly_run"))!=manual_full()):
        raise ValueError("state writes restricted to trusted main schedule")
    for key,env in (("source_run","GITHUB_RUN_ID"),("source_sha","GITHUB_SHA"),("source_attempt","GITHUB_RUN_ATTEMPT")):
        if str(report.get(key))!=os.environ.get(env):
            raise ValueError("state report provenance mismatch")
    base=os.environ["GITHUB_SHA"]
    if not re.fullmatch("[a-f0-9]{40}",base):
        raise ValueError("invalid main SHA")
    return base

def merge_worker_metrics(result,counters):
    if counters is None:
        return
    try:
        lines=[x for x in result.stderr.splitlines() if x.startswith("OPERATION_COUNTS ")]
        counters.merge(json.loads(lines[0].split(" ",1)[1]) if len(lines)==1 else None)
    except (AttributeError,ValueError,TypeError):
        counters.incomplete()


def bounded_check(host, *, counters=None):
    # An individual registry cannot hold the state update hostage or access
    # GitHub credentials. The caller still has the overall job deadline.
    env={k:v for k,v in os.environ.items() if k not in ("GH_TOKEN","GITHUB_TOKEN","GH_ENTERPRISE_TOKEN","GITHUB_ENTERPRISE_TOKEN")}
    try:
        result=subprocess.run([sys.executable,str(Path(__file__).with_name("check_domain_registration.py")),host]+(["--operation-metrics"] if counters is not None else []),
                              capture_output=True,text=True,check=True,timeout=REGISTRATION_DOMAIN_TIMEOUT,env=env)
        merge_worker_metrics(result,counters)
        data=json.loads(result.stdout)
        if not isinstance(data,dict) or data.get("status") not in ("registered","unregistered","inconclusive"):
            raise ValueError("invalid registration report")
        return data
    except (OSError,ValueError,subprocess.SubprocessError):
        if counters is not None:counters.incomplete()
        return {"status":"inconclusive","reason":"registration_deadline_or_error"}

def bounded_batch(hosts, *, budget=REGISTRATION_BUDGET, parking_scope=False,counters=None):
    # One credential-stripped worker. Reserve time for process startup/JSON
    # serialization; incomplete roots remain queued in State.
    if not hosts:
        return {}
    if len(hosts)>40 or not 0<budget<=REGISTRATION_BUDGET:
        raise ValueError("invalid registration batch")
    env={k:v for k,v in os.environ.items() if k not in ("GH_TOKEN","GITHUB_TOKEN","GH_ENTERPRISE_TOKEN","GITHUB_ENTERPRISE_TOKEN")}
    try:
        result=subprocess.run([sys.executable,str(Path(__file__).with_name("check_domain_registration.py")),
                               "--batch","--budget",str(max(0.001,budget-2))]+(["--parking-scope"] if parking_scope else [])+(["--operation-metrics"] if counters is not None else []),
                              input="\n".join(hosts)+"\n",capture_output=True,text=True,check=True,timeout=budget,env=env)
        merge_worker_metrics(result,counters)
        data=json.loads(result.stdout)
        if not isinstance(data,dict) or set(data)!=set(hosts):
            raise ValueError("invalid registration batch membership")
        for host,value in data.items():
            if not isinstance(value,dict) or value.get("status") not in ("registered","unregistered","inconclusive"):
                raise ValueError("invalid registration report")
            if value["status"]=="unregistered":
                root=value.get("registrable_domain")
                if not isinstance(root,str) or not (host==root or host.endswith("."+root)):
                    raise ValueError("registration root mismatch")
        return data
    except (OSError,ValueError,subprocess.SubprocessError):
        if counters is not None:counters.incomplete()
        return {h:{"status":"inconclusive","reason":"registration_batch_deadline_or_error"} for h in hosts}

def load_state(revision, *, existing_branch=False, allow_compact=True):
    # Distinguish a missing blob from a broken Git read or malformed JSON.
    # A new branch may start from a main without the seed file. Never erase
    # historical state if a previously initialized branch lost its file.
    entry=git("ls-tree",revision,"--",STATE)
    if not entry:
        if existing_branch and git("log","-1","--format=%H",revision,"--",STATE):
            raise ValueError("existing state branch lost historical state")
        return empty()
    if not re.fullmatch(r"100644 blob [0-9a-f]{40}\t"+re.escape(STATE),entry):
        raise ValueError("unexpected state file type")
    size=git("cat-file","-s",revision+":"+STATE)
    if not size.isdecimal() or not 0<int(size)<=MAX_BYTES:
        raise ValueError("state blob exceeds size limit")
    raw=git("show",revision+":"+STATE).encode()
    state=read_state(raw)
    if not allow_compact and parse(raw)["schema_version"]==3:
        raise ValueError("compact State writes disabled until migration integration")
    return state

def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def research_identity(plan_path, *, reservation=False):
    """Bind the research/reservation input, not a measurement or verdict report."""
    raw=plan_path.read_bytes()
    plan=json.loads(raw)
    base=context(plan)
    validate_identity(plan, os.environ)
    if ((not reservation and (plan.get("targets")!=[] or plan.get("batch_count")!=0))
            or not isinstance(plan.get("targets"),list) or type(plan.get("batch_count")) is not int
            or "state_tip" not in plan
            or type(plan.get("full_weekly_run")) is not bool
            or plan.get("week_key") is not None):
        raise ValueError("reservation requires a daily effective plan" if reservation else
                         "research-only persistence requires an empty daily effective plan")
    if plan["state_tip"] is not None and (not isinstance(plan["state_tip"],str)
            or not re.fullmatch(r"[0-9a-f]{40}",plan["state_tip"])):
        raise ValueError("invalid plan state tip")
    sha=digest(raw)
    if os.environ.get("VPN_PLAN_SHA256")!=sha:
        raise ValueError("effective research plan digest mismatch")
    cycle=plan.get("cycle_key")
    if (not isinstance(cycle,str) or date.fromisoformat(cycle).isoformat()!=cycle
            or cycle!=os.environ.get("VPN_CYCLE_KEY")):
        raise ValueError("research plan cycle mismatch")
    return plan,dict(receipt_version=2,base=base,run=plan["source_run"],
                     attempt=plan["source_attempt"],event=plan["event"],
                     full_weekly_run=plan["full_weekly_run"],cycle=cycle,
                     cycle_kind="reservation" if reservation else "research_only",report_sha256=None,plan_sha256=sha,
                     evidence_contract=plan["evidence_contract"])


def research_backlog(previous,plan):
    """Copy only scheduler research metadata; never credit observations or lock a day."""
    from weekly_vpn_plan import valid_host, compacted
    validate(previous)
    lock=previous.get("daily_plan")
    if lock and lock["cycle_key"]>plan["cycle_key"]:
        raise ValueError("stale research plan")
    queue=plan.get("research_queue")
    if (not isinstance(queue,dict) or len(queue)>2000
            or any(not valid_host(h) or compacted(h) or not isinstance(m,dict)
                   for h,m in queue.items())):
        raise ValueError("invalid durable research queue")
    out=json.loads(json.dumps(previous))
    out["research_queue"]={h:m for h,m in queue.items()
                           if out["domains"].get(h,{}).get("quarantine_status")!="evicted"}
    for key in ("scheduler_seen","scheduler_first_observation"):
        if not isinstance(plan.get(key),dict):
            raise ValueError("missing research scheduler metadata")
        out[key]=plan[key]
    out["scheduler_first_observation"]={h:m for h,m in out["scheduler_first_observation"].items()
                                        if h not in out["domains"]}
    if out!=previous:
        out["schema_version"]=2
    validate(out)
    return out


def utc_day():
    return datetime.now(timezone.utc).date().isoformat()


def reserved_backlog(previous, plan, digest):
    from weekly_vpn_daily_budget import KEY, LEGACY_KEY, reserve
    out=research_backlog(previous,plan)
    binding=reserve(previous,plan,digest,today=utc_day())
    if plan["targets"]:
        out[KEY]=binding
        out.pop(LEGACY_KEY,None)
    # Preserve new ordinary targets even if a cancelled attempt's base delta
    # disappears. Existing observations and special rotation/recovery lanes
    # retain their own scheduling policy; omitted shards still use vpn_pending.
    pending=out.get("vpn_pending",{})
    for row in plan["targets"]:
        if row["cohort"] in {"weekly_delta","weekly_hold","corporate_audit"} and row["host"] not in previous["domains"]:
            pending.setdefault(row["host"],dict(cohort=row["cohort"],type=row["type"],since=plan["cycle_key"]))
    if pending or "vpn_pending" in out:
        out["vpn_pending"]=pending
    out["schema_version"]=2
    validate(out)
    return out


def expected_plan_tip(report, reserved_evidence):
    if not reserved_evidence:
        return report.get("state_tip")
    tip=os.environ.get("VPN_RESERVED_STATE_TIP","")
    if not re.fullmatch(r"[0-9a-f]{40}",tip):
        raise ValueError("missing reserved State tip")
    return tip


def verify_reserved_evidence(previous, report, tip, base):
    from weekly_vpn_daily_budget import verify_report
    if not tip or git("rev-parse",tip+"^")!=(report["state_tip"] or base):
        raise ValueError("reservation is not the immediate child of the planned State")
    verify_report(previous,report,omitted_targets(report))


def report_identity(report_path, *, require_current=False, research_only=False, reservation=False):
    if research_only or reservation:
        return research_identity(report_path,reservation=reservation)
    raw=report_path.read_bytes()
    report=json.loads(raw)
    base=context(report)
    current=require_current or "evidence_contract" in report
    missing=omitted_targets(report)
    if current:
        if (type(report.get("evidence_contract")) is not int or
                report["evidence_contract"]!=EVIDENCE_VERSION or
                not isinstance(report.get("plan_sha256"),str) or
                not re.fullmatch(r"[0-9a-f]{64}",report["plan_sha256"]) or
                "state_tip" not in report or not report.get("cycle_key") or
                report.get("week_key") is not None or
                type(report.get("full_weekly_run")) is not bool or
                report.get("errors")!=[] or report.get("skipped")!=[] or
                type(report.get("targets")) is not int or report["targets"]<=0 or
                type(report.get("complete")) is not int or
                type(report.get("utls_complete")) is not int or
                report["complete"]!=report["targets"]-len(missing) or report["utls_complete"]!=report["targets"]-len(missing) or report["complete"]<=0):
            raise ValueError("current complete daily evidence required")
        if report["state_tip"] is not None and (not isinstance(report["state_tip"],str)
                or not re.fullmatch(r"[0-9a-f]{40}",report["state_tip"])):
            raise ValueError("invalid plan state tip")
    report_sha=digest(raw)
    if require_current and os.environ.get("VPN_REPORT_SHA256")!=report_sha:
        raise ValueError("collector report digest mismatch")
    cycle=report.get("cycle_key") or report.get("week_key")
    if not isinstance(cycle,str) or date.fromisoformat(cycle).isoformat()!=cycle:
        raise ValueError("invalid report cycle")
    if require_current and cycle!=os.environ.get("VPN_CYCLE_KEY"):
        raise ValueError("report cycle differs from current CI plan")
    identity=dict(receipt_version=2,base=base,run=report["source_run"],
                  attempt=report["source_attempt"],event=report["event"],
                  full_weekly_run=bool(report.get("full_weekly_run")),
                  cycle=cycle,cycle_kind="daily" if report.get("cycle_key") else "legacy_weekly",
                  report_sha256=report_sha,plan_sha256=report.get("plan_sha256"),
                  evidence_contract=report.get("evidence_contract"))
    return report,identity


def prepare(report_path,out,summary,receipt,*,require_current=False,research_only=False,reservation=False,reserved_evidence=False):
    report,identity=report_identity(report_path,require_current=require_current,research_only=research_only,reservation=reservation)
    base=identity["base"]
    if remote_sha("refs/heads/main")!=base:
        raise ValueError("main advanced during run")
    tip=remote_sha(REF)
    if "state_tip" in report and expected_plan_tip(report,reserved_evidence)!=tip:
        raise ValueError("state changed after effective VPN planning")
    if tip:
        git("fetch","--no-tags","origin",REF,remote=True)
        if git("rev-parse","FETCH_HEAD")!=tip:
            raise ValueError("state ref changed")
        if git("show","-s","--format=%ae%n%s",tip)!=BOT+"\n"+MESSAGE:
            raise ValueError("state branch has a non-bot commit")
        if git("diff","--name-only",tip+"^",tip)!=STATE:
            raise ValueError("state branch changed other files")
    prior=tip or base
    previous=load_state(prior,existing_branch=bool(tip))
    if reserved_evidence:
        verify_reserved_evidence(previous,report,tip,base)
    if research_only or reservation:
        next_state=(reserved_backlog(previous,report,identity["plan_sha256"]) if reservation
                    else research_backlog(previous,report))
        out.write_bytes(serialize_configured(next_state))
        summary.write_text("# Durable VPN plan binding and backlog\n\nNo VPN evidence or verdicts; no daily quota.\n" if reservation else
                           "# Research-only backlog\n\nNo VPN evidence or verdicts; current-cycle marker unchanged.\n")
        receipt.write_text(json.dumps(dict(identity,tip=tip,sha256=digest(out.read_bytes()),
                                           changed=int(next_state!=previous)),sort_keys=True)+"\n")
        return
    from augment_weekly_vpn_plan import traffic_candidates
    from discover_corporate_domains import load_seeds
    policy_root=Path(__file__).resolve().parent.parent
    seeds={h for _,h in load_seeds(policy_root/"data/corporate_discovery_seeds.tsv")}
    from retired_domains import read as read_registry, PATH as RETIRED_PATH
    registry=read_registry(policy_root/RETIRED_PATH) if (policy_root/RETIRED_PATH).is_file() else None
    from pipeline_telemetry import Counters
    counters=Counters()
    next_state,changed=update(previous,report,lambda host:bounded_check(host,counters=counters),
                              registration_batch=lambda hosts,**kw:bounded_batch(hosts,counters=counters,**kw),
                              retirement_registry=registry,
                              parking_scope_batch=lambda hosts,**kw: bounded_batch(hosts,parking_scope=True,counters=counters,**kw),
                              seeds=seeds,traffic=traffic_candidates(policy_root))
    out.write_bytes(serialize_configured(next_state))
    summary.write_text(report_text(next_state,changed))
    out.with_name("weekly-quarantine-report.json").write_text(json.dumps(dict(schema_version=1,cycle=identity["cycle"],source_run=identity["run"],source_attempt=identity["attempt"],source_sha=identity["base"],operation_counts=counters.snapshot(),changed_domains=len(changed),deferred_queue_age_days=report.get("deferred_queue_age_days"),deferred_queue_age_missing=report.get("deferred_queue_age_missing"),state_storage_version=parse(out.read_bytes())["schema_version"],state_bytes=out.stat().st_size),sort_keys=True)+"\n")
    receipt.write_text(json.dumps(dict(identity,tip=tip,sha256=digest(out.read_bytes()),
                                       changed=max(len(changed),1) if next_state!=previous else 0),
                                  sort_keys=True)+"\n")
    print(f"Quarantine: {len(changed)} newly recorded cycles; {len(next_state['domains'])} tracked")

def push(report_path,out,receipt,*,require_current=False,research_only=False,reservation=False,reserved_evidence=False):
    report,identity=report_identity(report_path,require_current=require_current,research_only=research_only,reservation=reservation)
    base=identity["base"]
    raw_proof=receipt.read_bytes()
    if require_current and os.environ.get("STATE_RECEIPT_SHA256")!=digest(raw_proof):
        raise ValueError("prepared state receipt digest mismatch")
    proof=json.loads(raw_proof)
    raw_data=out.read_bytes()
    data=raw_data.decode("utf-8")
    candidate=read_state(raw_data)
    if parse(raw_data)["schema_version"] != configured_storage(candidate):
        raise ValueError("prepared State storage configuration changed")
    if (not isinstance(proof,dict) or set(proof)!=set(identity)|{"tip","sha256","changed"} or
            any(type(proof[k]) is not type(v) or proof[k]!=v for k,v in identity.items()) or
            proof["sha256"]!=digest(raw_data) or
            type(proof["changed"]) is not int or proof["changed"]<0):
        raise ValueError("state receipt identity or content mismatch")
    tip=proof["tip"]
    if (("state_tip" in report and expected_plan_tip(report,reserved_evidence)!=tip) or
            remote_sha("refs/heads/main")!=base or remote_sha(REF)!=tip):
        raise ValueError("state changed before push")
    parent=tip or base
    previous=load_state(parent,existing_branch=bool(tip))
    if reserved_evidence:
        verify_reserved_evidence(previous,report,tip,base)
    if reservation and candidate!=reserved_backlog(previous,report,identity["plan_sha256"]):
        raise ValueError("reserved State changed outside bound plan and backlog")
    if research_only and candidate!=research_backlog(previous,report):
        raise ValueError("research-only State changed outside the bound backlog")
    if bool(proof["changed"])!=(candidate!=previous):
        raise ValueError("state receipt change flag mismatch")
    if not proof["changed"]:
        return tip
    with tempfile.TemporaryDirectory(prefix="geosite-state-index-") as tmp:
        env=dict(os.environ,GIT_INDEX_FILE=str(Path(tmp)/"index"),GIT_AUTHOR_NAME="github-actions[bot]",
                 GIT_AUTHOR_EMAIL=BOT,GIT_COMMITTER_NAME="github-actions[bot]",GIT_COMMITTER_EMAIL=BOT)
        git("read-tree",parent,env=env)
        blob=git("hash-object","-w","--stdin",input_text=data,env=env)
        git("update-index","--add","--cacheinfo",f"100644,{blob},{STATE}",env=env)
        tree=git("write-tree",env=env)
        commit=git("commit-tree",tree,"-p",parent,"-m",MESSAGE,env=env)
    if git("diff","--name-only",parent,commit)!=STATE:
        raise ValueError("refusing to change files other than quarantine state")
    if remote_sha("refs/heads/main")!=base or remote_sha(REF)!=tip:
        raise ValueError("ref moved before push")
    git("push","origin",f"{commit}:{REF}",remote=True)
    if remote_sha(REF)!=commit:
        raise ValueError("state push not visible")
    print("Persisted quarantine commit "+commit)
    return commit

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode",choices=["prepare","push"])
    p.add_argument("report",type=Path)
    p.add_argument("state",type=Path)
    p.add_argument("receipt",type=Path)
    p.add_argument("--summary",type=Path)
    mode=p.add_mutually_exclusive_group()
    mode.add_argument("--research-only",action="store_true")
    mode.add_argument("--reserve",action="store_true")
    mode.add_argument("--reserved-evidence",action="store_true")
    a=p.parse_args()
    options=dict(require_current=True,research_only=a.research_only,reservation=a.reserve,reserved_evidence=a.reserved_evidence)
    if a.mode=="prepare":
        if not a.summary: p.error("prepare requires --summary")
        prepare(a.report,a.state,a.summary,a.receipt,**options)
    else:
        tip=push(a.report,a.state,a.receipt,**options)
        if a.reserve:
            if not tip or not re.fullmatch(r"[0-9a-f]{40}",tip):
                raise ValueError("reservation did not produce a durable State tip")
            with open(os.environ["GITHUB_OUTPUT"],"a") as stream:
                stream.write("state_tip="+tip+"\n")
