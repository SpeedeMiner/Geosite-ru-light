#!/usr/bin/env python3
"""Persist only state in a bot-owned fast-forward branch, from main schedule."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from datetime import date, datetime, timezone
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('weekly_vpn_evidence_contract'); EVIDENCE_VERSION = _w4_m.VERSION; omitted_targets = _w4_m.omitted_targets; validate_identity = _w4_m.validate_identity
from domain_verification_state import update, validate, report_text, empty, REGISTRATION_DOMAIN_TIMEOUT, REGISTRATION_BUDGET
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('weekly_run'); weekly_context = _w4_m.weekly_context; manual_full = _w4_m.manual_full
from domain_verification_codec import read_state, parse, serialize_configured, configured_storage

REF="refs/heads/automation/domain-verification-state"
STATE="data/domain-verification-state.json"
MESSAGE="chore: record weekly domain verification state"
BOT="41898282+github-actions[bot]@users.noreply.github.com"

def git(*args,env=None,input_text=None):
    result=subprocess.run(["git",*args],env=env,input=input_text,text=True,capture_output=True,timeout=30)
    if result.returncode:
        raise RuntimeError("git "+args[0]+" failed ("+str(result.returncode)+")")
    return result.stdout.strip()

def remote_sha(ref):
    from locked_geosite_inputs import native
    try:
        raw=json.dumps(dict(ref=ref),sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")+b"\n"
        return json.loads(native("journal-release","remote-ref",raw=raw))
    except ValueError as exc:
        if re.search(r"git ls-remote failed",str(exc)):
            raise RuntimeError(str(exc)) from exc
        raise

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
        from locked_geosite_inputs import locked_cli
        result=subprocess.run([str(locked_cli()[1]),"registration-check",host]+(["--operation-metrics"] if counters is not None else []),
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
        from locked_geosite_inputs import locked_cli
        result=subprocess.run([str(locked_cli()[1]),"registration-check",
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

def state_git(mode,*args,raw=None):
    from locked_geosite_inputs import locked_cli
    result=subprocess.run([locked_cli()[1],"journal-release",mode,*args],
                          input=raw,capture_output=True,timeout=300)
    if result.returncode:
        message=result.stderr.decode().strip()
        if re.fullmatch(r"ERROR: git (?:fetch|push) failed(?: \(-?\d+\))?",message):
            raise RuntimeError(message.removeprefix("ERROR: "))
        failed=re.fullmatch(r"ERROR: git ([a-z-]+) failed: exit status (-?\d+)",message)
        if failed:
            raise RuntimeError(f"git {failed[1]} failed ({failed[2]})")
        raise ValueError(message)
    return result.stdout


def load_state(revision, *, existing_branch=False, allow_compact=True):
    # Native Git distinguishes a missing seed from a deleted or damaged State.
    # Independently validate the original stored bytes and logical evidence.
    raw=state_git("state-read",revision,"existing" if existing_branch else "new")
    if not raw:
        return empty()
    state=read_state(raw)
    if not allow_compact and parse(raw)["schema_version"]==3:
        raise ValueError("compact State writes disabled until migration integration")
    return state

def state_transaction(mode, **request):
    from locked_geosite_inputs import native
    raw=json.dumps(dict(mode=mode,**request),allow_nan=False).encode()
    return json.loads(native("journal-release","state-transaction",raw=raw))

def state_snapshot(base, report, reserved_evidence):
    check_tip="state_tip" in report
    expected=expected_plan_tip(report,reserved_evidence) if check_tip else None
    parent=(report["state_tip"] or base) if reserved_evidence else ""
    snapshot=state_transaction("read",base=base,tip=expected,check_tip=check_tip,
                               reserved_parent=parent)
    return decode_state_snapshot(snapshot)

def decode_state_snapshot(snapshot):
    raw=base64.b64decode(snapshot["data"],validate=True) if snapshot["data"] else b""
    return (read_state(raw) if raw else empty()),snapshot["tip"]

def current_state_snapshot():
    return decode_state_snapshot(state_transaction("current"))


def write_state_commit(parent,raw):
    return state_git("state-write",parent,digest(raw),raw=raw).decode("ascii").strip()


def verify_state_tip(tip):
    state_git("state-tip",tip)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _research_backlog(previous, plan, *, reservation=False, digest=None):
    # The native transition owns scheduler metadata and the optional binding.
    # Independent logical State validation remains on both sides.
    from locked_geosite_inputs import native
    validate(previous)
    request = dict(state=previous, plan=plan, reserve=reservation,
                   digest=digest, today=utc_day() if reservation else None)
    result = json.loads(native("vpn-effective-plan", "state-research",
                               raw=json.dumps(request, allow_nan=False).encode()))
    return validate(result)


def research_backlog(previous, plan):
    """Copy scheduler metadata without crediting observations."""
    return _research_backlog(previous, plan)


def utc_day():
    return datetime.now(timezone.utc).date().isoformat()


def reserved_backlog(previous, plan, digest):
    return _research_backlog(previous, plan, reservation=True, digest=digest)


def expected_plan_tip(report, reserved_evidence):
    if not reserved_evidence:
        return report.get("state_tip")
    tip=os.environ.get("VPN_RESERVED_STATE_TIP","")
    if not re.fullmatch(r"[0-9a-f]{40}",tip):
        raise ValueError("missing reserved State tip")
    return tip


def verify_reserved_evidence(previous, report, tip, base):
    from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('weekly_vpn_daily_budget'); verify_report = _w4_m.verify_report
    verify_report(previous,report,omitted_targets(report))


def report_identity(report_path, *, require_current=False, research_only=False, reservation=False):
    from locked_geosite_inputs import native
    raw = report_path.read_bytes()
    report = json.loads(raw)
    mode = "reservation" if reservation else "research" if research_only else "report"
    keys = ("event", "full_weekly_run", "source_run", "source_attempt", "source_sha",
            "evidence_contract", "canary_required", "tls_trust_store_required", "targets",
            "batch_count", "state_tip", "cycle_key", "week_key", "plan_sha256", "errors",
            "skipped", "complete", "utls_complete", "incomplete_shards", "status")
    projected = {k: report[k] for k in keys if k in report}
    if report.get("incomplete_shards") and isinstance(report.get("rows"), list):
        projected["rows"] = [{"host": r.get("host")} if isinstance(r, dict) else r
                             for r in report["rows"]]
    request = dict(report=projected, sha=digest(raw), mode=mode, current=require_current)
    identity = json.loads(native("vpn-effective-plan", "state-persist-identity",
                                 raw=json.dumps(request, allow_nan=False).encode()))
    return report, identity


def prepare(report_path,out,summary,receipt,*,require_current=False,research_only=False,reservation=False,reserved_evidence=False):
    report,identity=report_identity(report_path,require_current=require_current,research_only=research_only,reservation=reservation)
    base=identity["base"]
    previous,tip=state_snapshot(base,report,reserved_evidence)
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
    from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('augment_weekly_vpn_plan'); traffic_candidates = _w4_m.traffic_candidates
    from locked_geosite_inputs import load_seeds
    policy_root=Path(__file__).resolve().parent.parent
    seeds={h for _,h in load_seeds(policy_root/"data/corporate_discovery_seeds.tsv")}
    from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('retired_domains'); read_registry = _w4_m.read; RETIRED_PATH = _w4_m.PATH
    registry=read_registry(policy_root/RETIRED_PATH) if (policy_root/RETIRED_PATH).is_file() else None
    from locked_geosite_inputs import Counters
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
    candidate=read_state(raw_data)
    if parse(raw_data)["schema_version"] != configured_storage(candidate):
        raise ValueError("prepared State storage configuration changed")
    from locked_geosite_inputs import native
    native("vpn-effective-plan", "state-persist-proof",
           raw=json.dumps(dict(proof=proof, identity=identity, sha=digest(raw_data)),
                          allow_nan=False).encode())
    previous,tip=state_snapshot(base,report,reserved_evidence)
    if proof["tip"]!=tip:
        raise ValueError("state changed before push")
    if reserved_evidence:
        verify_reserved_evidence(previous,report,tip,base)
    if reservation and candidate!=reserved_backlog(previous,report,identity["plan_sha256"]):
        raise ValueError("reserved State changed outside bound plan and backlog")
    if research_only and candidate!=research_backlog(previous,report):
        raise ValueError("research-only State changed outside the bound backlog")
    if bool(proof["changed"])!=(candidate!=previous):
        raise ValueError("state receipt change flag mismatch")
    commit=state_transaction("push",base=base,tip=tip,changed=bool(proof["changed"]),
                             sha=digest(raw_data),data=base64.b64encode(raw_data).decode("ascii"))
    if proof["changed"]:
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
