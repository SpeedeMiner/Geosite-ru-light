"""Bounded monitoring of published exact rules, including restored names."""
from weekly_vpn_plan import valid_host,compacted

COHORT="published_parking"
CAP=10

def historical_row(state,host,oid):
    row=state["domains"].get(host,{})
    if row.get("retirement_operation_id")==oid:
        return row
    return state.get("retirement_archive",{}).get(oid,{})

def archive_monitor_generation(state,host,registry,day):
    """Archive a completed generation before admitting a new monitor row."""
    import json
    from discovery_cursor_artifact import native
    row=state["domains"].get(host,{})
    oid=row.get("retirement_operation_id")
    status=row.get("quarantine_status")
    archive_key="retirement_archive" if status=="excluded" else "promotion_archive"
    key=oid if status=="excluded" else host
    request=dict(host=host,row=row,entry=registry["domains"].get(host,{}),
                 applied=state.get("recovery_applied",{}).get(oid,{}),day=day,
                 exists=key in state.get(archive_key,{}))
    if status=="promoted":
        from domain_verification_state import utc_time
        try:
            request["row"]={**row,"applied_at":utc_time(row["applied_at"]).isoformat()}
        except (KeyError,TypeError,ValueError,AttributeError):
            pass
    action=json.loads(native("vpn-effective-plan","state-monitor-archive",
                            raw=json.dumps(request,allow_nan=False).encode()))
    if not action:
        return False
    if action not in ("retirement","promotion") or (action=="retirement") != (status=="excluded"):
        raise ValueError("invalid monitor archive result")
    state.setdefault(archive_key,{})[key]=row
    del state["domains"][host]
    return True

def due_hosts(registry,state,exact,roots,archive,day,*,allowed,limit=CAP,go_binary=None):
    from weekly_vpn_scheduler import lifecycle_request
    names=sorted(set(exact))
    return lifecycle_request("monitor-due",registry,state,day,limit=limit,go_binary=go_binary,
                             exact=names,roots=sorted(set(roots)),archive=sorted(set(archive)),
                             allowed=[h for h in names if valid_host(h) and not compacted(h) and allowed(h)])
