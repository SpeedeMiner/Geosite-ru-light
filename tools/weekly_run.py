"""Distinguish the actual event from a trusted manual full weekly cycle."""
from datetime import date,timedelta
import os
import sys

ANCHOR=date(2026,12,7)

def manual_full(env=None):
    env=os.environ if env is None else env
    return (env.get("GITHUB_EVENT_NAME")=="workflow_dispatch"
            and env.get("GITHUB_REF")=="refs/heads/main"
            and env.get("FULL_WEEKLY_RUN")=="true")

def weekly_context(env=None):
    env=os.environ if env is None else env
    return env.get("GITHUB_REF")=="refs/heads/main" and (
        env.get("GITHUB_EVENT_NAME")=="schedule" or manual_full(env))

def weekly_report(report):
    return report.get("event")=="schedule" or (
        report.get("event")=="workflow_dispatch" and report.get("full_weekly_run") is True)

def legacy_cycle_date(created,early=False):
    # Only the initial pre-anchor weekend may rehearse the first slot.
    # Never credit two weeks for observations on Saturday and Monday.
    if created<ANCHOR:
        if early and ANCHOR-timedelta(days=2)<=created:
            return ANCHOR
        raise ValueError("cycle predates rotation anchor")
    return created-timedelta(days=created.weekday())

def cycle_date(created,early=False):
    """UTC date, never backdated to a Monday."""
    return created

if __name__=="__main__":
    if not weekly_context():
        raise SystemExit("not a trusted weekly context")
    print(cycle_date(date.fromisoformat(sys.argv[1]),manual_full()).isoformat())
