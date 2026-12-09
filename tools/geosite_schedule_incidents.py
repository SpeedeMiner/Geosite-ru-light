#!/usr/bin/env python3
"""Read-only, attempt-bound job observations and stable incident proposals."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from geosite_schedule_watchdog import (
    WORKFLOW_ID, CONCLUSIONS, observe, timestamp, require, positive_int,
)

MAX_COMPLETED_RUNS=6
MAX_JOBS=100
REPOSITORY="SpeedeMiner/Geosite-ru-light"
FAILURES=CONCLUSIONS-{"success","skipped","neutral"}


def job_observation(run,payload):
    require(isinstance(payload,dict),"invalid job inventory")
    jobs=payload.get("jobs")
    total=payload.get("total_count")
    require(isinstance(jobs,list) and type(total) is int and
            0<=total==len(jobs)<=MAX_JOBS,"incomplete job inventory")
    seen=set()
    rows=[]
    for j in jobs:
        require(isinstance(j,dict) and positive_int(j.get("id")) and j["id"] not in seen,
                "invalid or duplicate job ID")
        require(j.get("run_id")==run["id"] and j.get("run_attempt")==run["attempt"]
                and j.get("head_sha")==run["source_sha"],"job/run attempt identity mismatch")
        name=j.get("name")
        require(isinstance(name,str) and 0<len(name)<=256 and
                not any(ord(c)<32 for c in name),"invalid job name")
        require(j.get("status")=="completed" and j.get("conclusion") in CONCLUSIONS,
                "nonterminal job in completed run")
        seen.add(j["id"])
        rows.append(dict(id=j["id"],name=name,conclusion=j["conclusion"]))
    rows.sort(key=lambda j:(j["name"],j["id"]))
    failed=[j for j in rows if j["conclusion"] in FAILURES]
    by_name={}
    for j in rows:
        by_name.setdefault(j["name"],[]).append(j["conclusion"])
    # These are observed job conclusions, never proof of delivery.
    # A partial rerun may omit jobs from earlier attempts.
    def observed(name):
        values=by_name.get(name,[])
        return values[0] if len(values)==1 else "not_observed" if not values else "ambiguous"
    build,recovery=observed("build"),observed("recovery")
    publish,delivery=observed("publish"),observed("post-publish")
    # Observed jobs cannot establish the recovery disposition or a durable
    # completion receipt. Partial reruns are especially ambiguous.
    kind="build_not_confirmed"
    if run["attempt"]==1 and run["conclusion"]=="success":
        if build=="success" and recovery in {"success","skipped","not_observed"}:
            kind="build_completed_observed"
        elif (recovery=="success" and build==publish==delivery=="skipped"
              and not failed):
            kind="recovery_only_observed"
    return dict(run_id=run["id"],attempt=run["attempt"],source_sha=run["source_sha"],
                run_kind=kind,recovery=recovery,toolkit=observed("weekly-vpn-kit"),
                jobs=rows,failed_jobs=failed,
                publish=publish,delivery=delivery,
                build=build,collector=observed("weekly-vpn-collect"),
                quarantine=observed("weekly-vpn-quarantine"),
                promotion=observed("auto-promotion"),
                partial_rerun_possible=run["attempt"]>1,
                delivery_verified=False)


def incident(key,cycle,kind,details):
    # Fingerprint deliberately excludes observation time, and the key
    # excludes attempt so reruns update the same execution incident.
    stable=dict(key=key,cycle=cycle,kind=kind,details=details)
    raw=json.dumps(stable,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
    return dict(stable,fingerprint=hashlib.sha256(raw).hexdigest(),
                resolution_verified=False)


def proposals(report,job_payloads):
    completed=[run for cycle in report["cycles"] for run in cycle["runs"]
               if run["status"]=="completed"]
    require(len(completed)<=MAX_COMPLETED_RUNS,"completed run budget exceeded")
    expected={str(run["id"]) for run in completed}
    require(isinstance(job_payloads,dict) and set(job_payloads)==expected,
            "missing or extra attempt inventory")
    observations=[]
    incidents=[]
    for cycle in report["cycles"]:
        day=cycle["cycle"]
        prefix=f"geosite:{WORKFLOW_ID}:{day}"
        if cycle["observation"]=="not_observed":
            incidents.append(incident(prefix+":missing",day,"missing",{}))
        if cycle["observation"]=="multiple_runs":
            incidents.append(incident(prefix+":multiple",day,"multiple",
                                      {"run_ids":sorted(r["id"] for r in cycle["runs"])}))
        for run in cycle["runs"]:
            runkey=prefix+f":run:{run['id']}"
            if run["late"]:
                incidents.append(incident(runkey+":late",day,"late",
                                          {"creation_delay_seconds":run["creation_delay_seconds"]}))
            state=run["observation"]
            jobs=None
            if run["status"]=="completed":
                jobs=job_observation(run,job_payloads[str(run["id"])])
                observations.append(jobs)
            # One incident for run status AND associated failed jobs.
            # Do not silently declare recovery on a successful rerun.
            if state not in {"run_success","active","queued"} or (jobs and jobs["failed_jobs"]):
                details=dict(run_id=run["id"],attempt=run["attempt"],observation=state,
                    failed_jobs=jobs["failed_jobs"] if jobs else [])
                incidents.append(incident(runkey+":execution",day,"execution",details))
    incidents.sort(key=lambda row:row["key"])
    require(len({x["key"] for x in incidents})==len(incidents),"duplicate incident key")
    return dict(schema_version=1,observed_at=report["observed_at"],
                cycles=[c["cycle"] for c in report["cycles"]],
                job_observations=observations,incidents=incidents,
                authorization=False,delivery_verified=False)


def compare(previous,current):
    """Propose new/changed incidents; absence is never a closure instruction."""
    require(isinstance(previous,dict) and previous.get("schema_version")==1
            and previous.get("authorization") is False
            and previous.get("delivery_verified") is False,
            "invalid prior incident snapshot")
    old={}
    for row in previous["incidents"]:
        rebuilt=incident(row["key"],row["cycle"],row["kind"],row["details"])
        require(row==rebuilt and row["key"] not in old,"invalid previous incident")
        old[row["key"]]=row
    updates=[]
    for row in current["incidents"]:
        prior=old.pop(row["key"],None)
        status="new" if prior is None else (
            "unchanged" if row["fingerprint"]==prior["fingerprint"] else "changed")
        updates.append(dict(key=row["key"],change=status,resolution_verified=False))
    for key,row in sorted(old.items()):
        status="no_longer_observed_unverified" if row["cycle"] in current["cycles"] else "outside_window"
        updates.append(dict(key=key,change=status,resolution_verified=False))
    return sorted(updates,key=lambda row:row["key"])


def fetch_jobs(report):
    """Exact attempt endpoint, not the mutable latest-jobs view."""
    result={}
    runs=[r for c in report["cycles"] for r in c["runs"] if r["status"]=="completed"]
    require(len(runs)<=MAX_COMPLETED_RUNS,"completed run budget exceeded")
    for run in runs:
        endpoint=f"repos/{REPOSITORY}/actions/runs/{run['id']}/attempts/{run['attempt']}/jobs?per_page=100"
        raw=subprocess.check_output(["gh","api","--method","GET",endpoint],timeout=20)
        require(len(raw)<=8*1024*1024,"job response exceeds limit")
        result[str(run["id"])]=json.loads(raw)
    return result


def read_json(path,limit):
    require(path.is_file() and 0<path.stat().st_size<=limit,"invalid snapshot file")
    return json.loads(path.read_bytes())


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("inventory",type=Path)
    p.add_argument("--now",required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--previous",type=Path)
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--jobs",type=Path)
    mode.add_argument("--fetch-jobs",action="store_true")
    args=p.parse_args()
    report=observe(read_json(args.inventory,4*1024*1024),timestamp(args.now))
    payload=fetch_jobs(report) if args.fetch_jobs else read_json(args.jobs,48*1024*1024)
    result=proposals(report,payload)
    if args.previous:
        result["comparison"]=compare(read_json(args.previous,8*1024*1024),result)
    with args.output.open("x",encoding="utf-8") as stream:
        json.dump(result,stream,indent=2,sort_keys=True)
        stream.write("\n")
    print(f"SCHEDULE_INCIDENTS incidents={len(result['incidents'])} "
          f"completed_runs={len(result['job_observations'])} resolution_verified=false")


if __name__=="__main__":
    main()
