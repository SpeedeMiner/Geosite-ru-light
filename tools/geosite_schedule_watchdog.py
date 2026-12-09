#!/usr/bin/env python3
"""Read-only schedule observations. No release, State, issue or dispatch authority."""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re

WORKFLOW_ID=367492053
WORKFLOW_PATH=".github/workflows/blank.yml"
MAX_RUNS=100
HISTORY_DAYS=3
SCHEDULE_HOUR=0
SCHEDULE_MINUTE=0
LATE_AFTER=2*3600
MISSING_AFTER=12*3600
QUEUE_AFTER=3600
ACTIVE_AFTER=2*3600
SHA=re.compile(r"[0-9a-f]{40}")
ACTIVE={"queued","requested","waiting","pending","in_progress"}
CONCLUSIONS={"success","failure","cancelled","timed_out","action_required",
             "neutral","skipped","stale","startup_failure"}


def require(ok,message):
    if not ok:
        raise ValueError(message)


def timestamp(value):
    require(isinstance(value,str) and value.endswith("Z"),"expected UTC timestamp")
    parsed=datetime.fromisoformat(value[:-1]+"+00:00")
    return parsed.astimezone(timezone.utc)


def positive_int(value):
    return type(value) is int and value>0


def inspect_run(run,now,first_day):
    require(isinstance(run,dict),"invalid run")
    require(run.get("event")=="schedule" and run.get("head_branch")=="main",
            "unexpected run query scope")
    created=timestamp(run["created_at"])
    require(first_day<=created.date()<=now.date() and created<=now,
            "run outside requested observation window")
    if run.get("workflow_id")!=WORKFLOW_ID:
        require(run.get("path")!=WORKFLOW_PATH,"unexpected production workflow identity")
        return None
    require(run.get("path")==WORKFLOW_PATH,"unexpected production workflow path")
    require(positive_int(run.get("id")) and positive_int(run.get("run_attempt")),
            "invalid run identity")
    require(isinstance(run.get("head_sha"),str) and SHA.fullmatch(run["head_sha"]),
            "invalid source SHA")
    status=run.get("status")
    conclusion=run.get("conclusion")
    require(status in ACTIVE or status=="completed","unknown run status")
    require(conclusion in CONCLUSIONS if status=="completed" else conclusion is None,
            "inconsistent run conclusion")
    started=timestamp(run["run_started_at"]) if run.get("run_started_at") else None
    updated=timestamp(run["updated_at"])
    require(created<=updated<=now and (started is None or created<=started<=updated),
            "invalid run timestamps")
    require(status not in {"completed","in_progress"} or started is not None,
            "missing run start timestamp")
    # run_started_at is Actions metadata, not necessarily first job execution.
    expected=created.replace(hour=SCHEDULE_HOUR,minute=SCHEDULE_MINUTE,second=0,microsecond=0)
    delay=int((created-expected).total_seconds())
    require(delay>=0,"run creation before configured daily slot")
    queue_age=int((now-created).total_seconds())
    elapsed=int(((updated if status=="completed" else now)-started).total_seconds()) if started else None
    if status=="completed":
        state="run_success" if conclusion=="success" else "run_"+conclusion
    elif status=="in_progress":
        state="active_overdue" if elapsed>=ACTIVE_AFTER else "active"
    else:
        state="queued_overdue" if queue_age>=QUEUE_AFTER else "queued"
    return dict(id=run["id"],attempt=run["run_attempt"],source_sha=run["head_sha"],
        created_at=run["created_at"],started_at=run.get("run_started_at"),
        updated_at=run["updated_at"],status=status,conclusion=conclusion,
        observation=state,creation_delay_seconds=delay,
        late=delay>=LATE_AFTER,elapsed_seconds=elapsed)


def observe(payload,now):
    require(now.tzinfo is not None and now.utcoffset()==timedelta(0),"UTC clock required")
    require(isinstance(payload,dict),"invalid run inventory")
    runs=payload.get("workflow_runs")
    total=payload.get("total_count")
    require(isinstance(runs,list) and type(total) is int and
            0<=total==len(runs)<=MAX_RUNS,"incomplete or oversized run inventory")
    first_day=now.date()-timedelta(days=HISTORY_DAYS-1)
    groups={}
    ids=set()
    for raw in runs:
        run=inspect_run(raw,now,first_day)
        if run is None:
            continue
        require(run["id"] not in ids,"duplicate API run identity")
        ids.add(run["id"])
        groups.setdefault(timestamp(run["created_at"]).date(),[]).append(run)
    cycles=[]
    for offset in range(HISTORY_DAYS):
        day=first_day+timedelta(days=offset)
        expected=datetime.combine(day,datetime.min.time(),timezone.utc).replace(
            hour=SCHEDULE_HOUR,minute=SCHEDULE_MINUTE)
        age=int((now-expected).total_seconds())
        items=sorted(groups.get(day,[]),key=lambda r:(r["created_at"],r["id"]))
        if not items:
            state="not_observed" if age>=MISSING_AFTER else "within_grace"
        elif len(items)>1:
            state="multiple_runs"
        else:
            state=items[0]["observation"]
        alerts=[]
        if state=="not_observed":
            alerts.append("no_schedule_run_observed")
        if state=="multiple_runs":
            alerts.append("multiple_distinct_schedule_runs")
        for run in items:
            if run["late"]:
                alerts.append("late_creation")
            if run["observation"] not in {"run_success","active","queued"}:
                alerts.append(run["observation"])
        cycles.append(dict(cycle=day.isoformat(),expected_at=expected.isoformat(),
            observation=state,runs=items,alerts=sorted(set(alerts))))
    return dict(schema_version=1,observed_at=now.isoformat(),
        workflow_id=WORKFLOW_ID,workflow_path=WORKFLOW_PATH,
        grouping="UTC creation date; intended cron slot unavailable",
        thresholds_seconds=dict(late=LATE_AFTER,missing=MISSING_AFTER,
            queued=QUEUE_AFTER,active=ACTIVE_AFTER),
        cycles=cycles,authorization=False,delivery_verified=False)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory",type=Path)
    parser.add_argument("--now",required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    require(args.inventory.is_file() and args.inventory.stat().st_size<=4*1024*1024,
            "invalid inventory file")
    report=observe(json.loads(args.inventory.read_bytes()),timestamp(args.now))
    with args.output.open("x",encoding="utf-8") as stream:
        json.dump(report,stream,indent=2,sort_keys=True)
        stream.write("\n")
    for cycle in report["cycles"]:
        print("SCHEDULE_WATCHDOG "+cycle["cycle"]+" "+cycle["observation"]+
              " alerts="+",".join(cycle["alerts"]))


if __name__=="__main__":
    main()
