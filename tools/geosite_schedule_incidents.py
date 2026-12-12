#!/usr/bin/env python3
"""Read-only, attempt-bound job observations and stable incident proposals."""
import argparse
import hashlib
import json
import io
import re
import zipfile
from pathlib import Path
import subprocess

from geosite_schedule_watchdog import (
    WORKFLOW_ID, CONCLUSIONS, observe, timestamp, require, positive_int,
)

MAX_COMPLETED_RUNS=6
MAX_JOBS=100
REPOSITORY="SpeedeMiner/Geosite-ru-light"
FAILURES=CONCLUSIONS-{"success","skipped","neutral"}


MAX_DIAGNOSTICS_BYTES=256*1024
DIAGNOSTIC_REASONS={
    "network_failure","http_404","upstream_unavailable","http_failure",
    "snapshot_missing","checksum_mismatch","archive_invalid","lkg_allowed",
    "live_source_failure","live_freshness_blocked","no_eligible_promotion",
    "eligible_promotion_validation_failed","verified",
}
DIAGNOSTIC_METHODS={"local_snapshot","durable_storage","pinned_upstream",
                    "live_lkg","live_upstream","promotion_plan","promotion_validation"}


def decode_diagnostics(raw, modes):
    """Read only explicit JSONL receipts, never command echoes or fixture logs."""
    require(len(raw)<=MAX_DIAGNOSTICS_BYTES, "diagnostic receipt too large")
    result=[]
    for line in raw.splitlines():
        row=json.loads(line)
        require(isinstance(row,dict) and set(row)=={
            "schema","mode","source","revision","expected_digest","fetch_method","failure_reason"},
            "invalid diagnostic receipt fields")
        require(row["schema"]==1 and row["mode"] in modes and
                row["fetch_method"] in DIAGNOSTIC_METHODS and row["failure_reason"] in DIAGNOSTIC_REASONS
                and isinstance(row["source"],str) and re.fullmatch(r"[a-z0-9-]{1,64}",row["source"]),
                "invalid diagnostic identity")
        for name,size in (("revision",40),("expected_digest",64)):
            value=row[name]
            require(value is None or (isinstance(value,str) and re.fullmatch(r"[0-9a-f]{"+str(size)+"}",value)),
                    "invalid diagnostic digest")
        result.append(row)
    require(len(result)<=1024,"too many diagnostic rows")
    return result


def read_diagnostic_zip(raw, asset, run, filename, modes):
    require(asset.get("digest")=="sha256:"+hashlib.sha256(raw).hexdigest() and
            asset.get("size_in_bytes")==len(raw) and len(raw)<=MAX_DIAGNOSTICS_BYTES,
            "diagnostic artifact digest/size mismatch")
    identity=asset.get("workflow_run") or {}
    require(identity.get("id")==run["id"] and identity.get("head_sha")==run["source_sha"],
            "diagnostic artifact run identity mismatch")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        entries=z.infolist()
        require(len(entries)==1 and entries[0].filename==filename and
                entries[0].file_size<=MAX_DIAGNOSTICS_BYTES,"invalid diagnostic artifact inventory")
        return decode_diagnostics(z.read(entries[0]),modes)


def fetch_diagnostics(run):
    """Best-effort observation; missing evidence never proves recovery."""
    listing=subprocess.check_output(["gh","api","--method","GET",
        f"repos/{REPOSITORY}/actions/runs/{run['id']}/artifacts?per_page=100"],timeout=12)
    require(len(listing)<=2*1024*1024,"diagnostic artifact inventory too large")
    inventory=json.loads(listing)
    assets=inventory["artifacts"]
    require(inventory["total_count"]==len(assets)<=100,"incomplete diagnostic artifact inventory")
    found=[]
    for stem,filename,modes in (
        ("geosite-input-diagnostics","geosite-input-diagnostics.jsonl",{"live","locked"}),
        ("geosite-promotion-diagnostics","input-diagnostics.jsonl",{"locked","promotion"}),
    ):
        name=f"{stem}-{run['attempt']}"
        matches=[a for a in assets if a["name"]==name and not a["expired"]]
        if not matches:
            continue
        require(len(matches)==1 and positive_int(matches[0]["id"]) and
                0<matches[0]["size_in_bytes"]<=MAX_DIAGNOSTICS_BYTES,"invalid diagnostic artifact")
        asset=matches[0]
        raw=subprocess.check_output(["gh","api","--method","GET",
            f"repos/{REPOSITORY}/actions/artifacts/{asset['id']}/zip"],timeout=12)
        found.extend(read_diagnostic_zip(raw,asset,run,filename,modes))
    return found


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
    diagnostics=payload.get("input_diagnostics",[])
    require(isinstance(diagnostics,list),"invalid diagnostic inventory")
    # Re-validate externally supplied offline fixtures too.
    checked=decode_diagnostics(b"\n".join(json.dumps(row).encode() for row in diagnostics),
                               {"live","locked","promotion"})
    return dict(run_id=run["id"],attempt=run["attempt"],source_sha=run["source_sha"],
                **({"input_diagnostics":checked} if checked else {}),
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
                if jobs and jobs.get("input_diagnostics"):
                    details["input_diagnostics"]=jobs["input_diagnostics"]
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
        payload=json.loads(raw)
        job_observation(run,payload)  # validate attempt before supplementary reads
        try:
            diagnostic=fetch_diagnostics(run)
        except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError, zipfile.BadZipFile):
            diagnostic=[]  # absence/invalid evidence cannot suppress the original incident
        if diagnostic:
            payload["input_diagnostics"]=diagnostic
        result[str(run["id"])]=payload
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
