"""Recover advisory research from completed trusted plans before a State write.

Never use Actions artifacts to credit VPN work or bind a new attempt.
Only an exact current State-tip match can recover a plan's research fields.
"""
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import time
import zipfile
from datetime import date, datetime, timezone

from build_domain_research_queue import merge_provenance
from discovery_cursor_artifact import unique
from domain_verification_state import validate
from weekly_vpn_scheduler import history_request, history_batch
from persist_domain_verification import research_backlog
from weekly_vpn_evidence_contract import validate_identity
from weekly_vpn_daily_budget import plan_row

NAME="weekly-vpn-effective-plan"
MAX_BYTES=8*1024*1024
MAX_RUNS=12
TIME_LIMIT=20


def trusted_run(run, repo):
    return (run.get("path")==".github/workflows/blank.yml"
            and run.get("head_branch")=="main"
            and run.get("repository",{}).get("full_name")==repo
            and run.get("head_repository",{}).get("full_name")==repo
            and run.get("event") in {"schedule","workflow_dispatch"}
            and run.get("status")=="completed"
            and type(run.get("id")) is int and run["id"]>0
            and type(run.get("run_attempt")) is int and run["run_attempt"]>0
            and re.fullmatch(r"[0-9a-f]{40}",run.get("head_sha","")) is not None)


def restore(state, raw, artifact, run, *, repo, tip, cycle, ancestor, go_binary=None):
    if not trusted_run(run,repo) or not ancestor(run["head_sha"]):
        raise ValueError("untrusted prior plan workflow")
    origin=artifact.get("workflow_run",{})
    repo_id=run["repository"]["id"]
    if (artifact.get("name")!=NAME or artifact.get("expired") is not False
            or origin.get("id")!=run["id"] or origin.get("head_sha")!=run["head_sha"]
            or origin.get("head_branch")!="main"
            or origin.get("repository_id")!=repo_id or origin.get("head_repository_id")!=repo_id
            or not 0<len(raw)<=MAX_BYTES
            or artifact.get("digest")!="sha256:"+hashlib.sha256(raw).hexdigest()):
        raise ValueError("prior plan artifact identity or digest mismatch")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        files=[x for x in archive.infolist() if x.filename=="manifest.json"]
        if (len(files)!=1 or not 0<files[0].file_size<=MAX_BYTES
                or stat.S_ISLNK(files[0].external_attr>>16)):
            raise ValueError("invalid prior plan manifest member")
        manifest_raw=archive.read(files[0])
    plan=json.loads(manifest_raw,object_pairs_hook=unique,
                    parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite plan")))
    validate_identity(plan,dict(GITHUB_RUN_ID=str(run["id"]),GITHUB_RUN_ATTEMPT=str(run["run_attempt"]),
                                GITHUB_SHA=run["head_sha"],GITHUB_EVENT_NAME=run["event"]))
    origin_day=datetime.fromisoformat(run["created_at"].replace("Z","+00:00")).astimezone(timezone.utc).date()
    if (plan.get("state_tip")!=tip or "state_tip" not in plan
            or plan.get("cycle_key")!=origin_day.isoformat() or origin_day>date.fromisoformat(cycle)
            or plan.get("week_key") is not None or type(plan.get("full_weekly_run")) is not bool
            or (run["event"]=="workflow_dispatch" and not plan["full_weekly_run"])):
        raise ValueError("prior plan State tip or cycle mismatch")
    plan_row(plan,hashlib.sha256(manifest_raw).hexdigest())
    recovered=research_backlog(state,plan)
    # Merge only validated advisory fields. Do not copy targets, pending
    # measurement work, daily marker, plan binding, domain rows, or evidence.
    out=dict(state)
    queue=dict(state.get("research_queue",{}))
    for host, meta in recovered["research_queue"].items():
        queue[host]=merge_provenance(meta,queue.get(host,{}))
    if len(queue)>2000:
        raise ValueError("recovered research queue exceeds cap")
    out["research_queue"]=queue
    seen=dict(state.get("scheduler_seen",{}))
    for host, day in recovered["scheduler_seen"].items():
        seen[host]=min(day,seen.get(host,day))
    out["scheduler_seen"]=seen
    first=dict(state.get("scheduler_first_observation",{}))
    origins=recovered["scheduler_first_observation"]
    requests=[history_request(first.get(host,{}),research=meta) for host,meta in origins.items()]
    first.update(zip(origins,history_batch(requests,go_binary=go_binary)))
    out["scheduler_first_observation"]=first
    validate(out)
    return out


def recover(state, tip, cycle, *, go_binary=None):
    """Bounded best-effort Actions read. Current State is the sole evidence authority."""
    repo=os.environ["GITHUB_REPOSITORY"]
    current=os.environ["GITHUB_RUN_ID"]
    base=os.environ["GITHUB_SHA"]
    deadline=time.monotonic()+TIME_LIMIT
    def api(path):
        left=deadline-time.monotonic()
        if left<=0:
            raise TimeoutError("prior plan recovery deadline")
        return subprocess.run(["gh","api",path],check=True,stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL,timeout=min(5,left)).stdout
    def ancestor(sha):
        return subprocess.run(["git","merge-base","--is-ancestor",sha,base],
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                              timeout=3).returncode==0
    def warn():
        print("RESEARCH_RECOVERY prior plan unavailable or rejected; retaining durable State")
    try:
        runs=json.loads(api(f"repos/{repo}/actions/workflows/blank.yml/runs?branch=main&status=completed&per_page=30"))["workflow_runs"]
        runs=[x for x in runs if trusted_run(x,repo) and str(x["id"])!=current][:MAX_RUNS]
    except (ValueError,KeyError,TypeError,AttributeError,OSError,subprocess.SubprocessError,TimeoutError):
        warn()
        return state
    out=state
    for run in runs:
        if time.monotonic()>=deadline:
            warn()
            break
        try:
            if not ancestor(run["head_sha"]):
                continue
            artifacts=json.loads(api(f"repos/{repo}/actions/runs/{run['id']}/artifacts?name={NAME}&per_page=100"))["artifacts"]
            if len(artifacts)!=1:
                continue
            a=artifacts[0]
            if (a.get("expired") is not False or type(a.get("id")) is not int
                    or not 0<a.get("size_in_bytes",0)<=MAX_BYTES):
                continue
            raw=api(f"repos/{repo}/actions/artifacts/{a['id']}/zip")
            out=restore(out,raw,a,run,repo=repo,tip=tip,cycle=cycle,ancestor=ancestor,go_binary=go_binary)
            print(f"RESEARCH_RECOVERY recovered advisory plan run={run['id']} artifact={a['id']}")
        except (ValueError,KeyError,TypeError,AttributeError,OSError,subprocess.SubprocessError,TimeoutError,zipfile.BadZipFile):
            warn()
    return out
