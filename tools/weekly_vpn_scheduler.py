"""Deterministic VPN scheduling hints, never evidence or routing authority."""
from datetime import date,timedelta
import json

STABLE={"UNKNOWN","DEAD","HTTPS_INVALID","GEO_OR_WAF_BLOCKED"}
STABLE_DAYS=(3,7,14,30,60)
TEMP_DAYS=(2,4)
SEEN_CAP=4000
PUBLISHED_LIMIT=10


def failure_kind(verdict,proof):
    if verdict not in STABLE:
        return None
    if any((type(p.get("http")) is int and 500<=p["http"]<=599)
           or "timeout" in str(p.get("error") or p.get("reason") or "")
           for p in proof.values()):
        return "temporary"
    return "stable"


def backoff(row,previous,day,proof,*,published):
    kind=failure_kind(row["last_status"],proof)
    if not kind:
        return
    old=previous or {}
    count=1
    if (old.get("last_status")==row["last_status"] and old.get("vpn_failure_kind")==kind
            and old.get("source")==row["source"] and old.get("rule_type")==row["rule_type"]):
        count=min(5,old.get("vpn_stability",0)+1)
    delays=TEMP_DAYS if kind=="temporary" else STABLE_DAYS
    row.update(vpn_failure_kind=kind,vpn_stability=count,
               next_check_after=(day+timedelta(days=delays[min(count-1,len(delays)-1)])).isoformat())
    # This is a scheduling suspension, not the terminal registry eviction.
    if kind=="stable" and count>=3 and not published:
        row["vpn_suspended"]=True


def validate_backoff(row):
    if not any(k in row for k in ("next_check_after","vpn_stability","vpn_failure_kind","vpn_suspended")):
        return
    kind=row.get("vpn_failure_kind")
    count=row.get("vpn_stability")
    if kind not in {"temporary","stable"} or type(count) is not int or not 1<=count<=5:
        raise ValueError("invalid VPN backoff")
    day=date.fromisoformat(row["cycle_key"])
    delays=TEMP_DAYS if kind=="temporary" else STABLE_DAYS
    if date.fromisoformat(row["next_check_after"])!=day+timedelta(days=delays[min(count-1,len(delays)-1)]):
        raise ValueError("invalid VPN backoff date")
    if "vpn_suspended" in row and (row["vpn_suspended"] is not True or kind!="stable" or count<3
                                  or row.get("published_rule") or row.get("source")=="unknown_rotation"):
        raise ValueError("invalid VPN suspension")


def scheduler_request(command, targets, domains, seen, day, *, go_binary=None, **extra):
    from discovery_cursor_artifact import native
    # Transfer only scheduling fields, not the State evidence history.
    target_fields = ("direct_reasons", "scheduler_degradation")
    prior_fields = ("cycle_key", "last_week_key", "next_check_after", "last_checked_at")
    request = dict(
        targets={h: {**{k: row[k] for k in target_fields if k in row},
                     "research": {"first_seen_at": (row.get("research") or {}).get("first_seen_at")}}
                 for h, row in targets.items()},
        domains={h: {**{k: domains[h][k] for k in prior_fields if k in domains[h]},
                     "parking_receipts": [True] if domains[h].get("parking_receipts") else []}
                 for h in targets if h in domains},
        seen={h: seen[h] for h in targets if h in seen}, day=day.isoformat(), **extra)
    return json.loads(native("vpn-effective-plan", command,
        raw=json.dumps(request).encode(), go_binary=go_binary))


def oldest_dates(targets, domains, seen, day, *, go_binary=None):
    return scheduler_request("oldest", targets, domains, seen, day, go_binary=go_binary)


def schedule_candidates(targets, archived, domains, seen, day, pending, confirm, recovery, monitor, cap, *, go_binary=None):
    return scheduler_request("select", targets, domains, seen, day, go_binary=go_binary,
        archived=sorted(archived), pending={h: {"since": pending[h]["since"]} for h in targets if h in pending},
        confirm=sorted(confirm), recovery=sorted(recovery), monitor=sorted(monitor), cap=cap)


def select_candidates(*args, **kwargs):
    result = schedule_candidates(*args, **kwargs)
    return set(result["keep"]), {int(k): v for k, v in result["lanes"].items()}


def prescreen(suspended,published,day,*,counters=None,go_binary=None):
    from discovery_cursor_artifact import native
    request=dict(suspended=list(suspended),published=list(published),day=day.isoformat())
    rows=json.loads(native("vpn-effective-plan","prescreen",raw=json.dumps(request).encode(),go_binary=go_binary))
    result={}
    for row in rows:
        health=row["health"]
        if counters is not None:
            if health is None:
                counters.incomplete()
            else:
                counters.merge(row["operation_counts"])
        result[row["host"]]=health or {}
    return result
