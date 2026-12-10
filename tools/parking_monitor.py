"""Bounded monitoring of published exact rules, including restored names."""
from datetime import date,timedelta
from weekly_vpn_plan import valid_host,compacted
from retired_domains import validate as validate_registry

COHORT="published_parking"
CAP=10

def historical_row(state,host,oid):
    row=state["domains"].get(host,{})
    if row.get("retirement_operation_id")==oid:
        return row
    return state.get("retirement_archive",{}).get(oid,{})

def archive_restored(state,host,registry,day):
    row=state["domains"].get(host,{})
    oid=row.get("retirement_operation_id")
    if not oid or row.get("quarantine_status")!="excluded":
        return False
    entry=registry["domains"].get(host,{})
    applied=state.get("recovery_applied",{}).get(oid,{})
    if (entry.get("status")!="restored" or entry.get("operation_id")!=oid
            or applied.get("host")!=host or applied.get("recovery_event")!=entry["history"][0]
            or date.fromisoformat(day)<=date.fromisoformat(entry["history"][0]["restored_on"])):
        return False
    archive=state.setdefault("retirement_archive",{})
    if oid in archive:
        raise ValueError("duplicate archived retirement")
    archive[oid]=row
    del state["domains"][host]
    return True

def promotion_due(row,day):
    from domain_verification_state import OID,utc_time
    try:
        return (row.get("quarantine_status")=="promoted" and row.get("rule_type")=="full:"
                and OID.fullmatch(row["applied_commit"]) is not None
                and date.fromisoformat(day)>=utc_time(row["applied_at"]).date()+timedelta(days=1))
    except (KeyError,TypeError,ValueError,AttributeError):
        return False

def archive_promoted(state,host,day):
    row=state["domains"].get(host,{})
    if not promotion_due(row,day):
        return False
    archive=state.setdefault("promotion_archive",{})
    if host in archive:
        raise ValueError("duplicate archived promotion")
    archive[host]=row
    del state["domains"][host]
    return True

def due_hosts(registry,state,exact,roots,archive,day,*,allowed,limit=CAP):
    validate_registry(registry)
    today=date.fromisoformat(day)
    if type(limit) is not int or not 0<=limit<=CAP:
        raise ValueError("invalid published monitor cap")
    roots=set(roots)
    result=[]
    for h in sorted(set(exact)):
        if not valid_host(h) or compacted(h) or not allowed(h):
            continue
        if any(".".join(h.split(".")[i:]) in roots for i in range(len(h.split(".")))):
            continue
        prior=state["domains"].get(h,{})
        entry=registry["domains"].get(h,{})
        if entry.get("status")=="retired":
            continue
        restored=entry.get("status")=="restored"
        if h in archive and not restored and prior.get("source")!=COHORT and not promotion_due(prior,day):
            continue
        if restored and prior.get("quarantine_status")=="excluded":
            oid=entry["operation_id"]
            if prior.get("retirement_operation_id")!=oid or oid not in state.get("recovery_applied",{}):
                continue
            due=date.fromisoformat(entry["history"][0]["restored_on"])+timedelta(days=1)
        elif promotion_due(prior,day):
            from domain_verification_state import utc_time
            due=utc_time(prior["applied_at"]).date()+timedelta(days=1)
        elif prior.get("source")==COHORT:
            # Do not saturate the ten-slot lane with permanently healthy
            # hosts. Parking streaks retain their exact nine-day cadence.
            due=date.fromisoformat(prior["cycle_key"])+timedelta(days=9 if prior.get("parking_receipts") else 90)
            # Keep parking receipts on their generation-bound grid. Other
            # verified negative observations use the adaptive backoff.
            if not prior.get("parking_receipts") and prior.get("next_check_after"):
                due=date.fromisoformat(prior["next_check_after"])
        elif not prior:
            due=date.min
        else:
            continue
        if today>=due:
            # Reserve timely follow-up for already observed parking; then
            # prioritize restored names and oldest unmeasured exact rules.
            priority=0 if prior.get("parking_receipts") and prior.get("source")==COHORT else 1 if restored else 2
            result.append((priority,due,h))
    return [h for _,__,h in sorted(result)[:limit]]
