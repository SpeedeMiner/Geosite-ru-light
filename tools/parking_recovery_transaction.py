"""Recovery of an exact previously retired rule. Pure transaction helpers."""
from hashlib import sha256
from retired_domains import canonical, recovery_event, restored, conflicts
from parking_recovery import consecutive, current_reasons
from weekly_vpn_plan import valid_host,compacted
from copy import deepcopy

KIND="parking_recovery"

def digest(value):
    return sha256(canonical(value)).hexdigest()

def split_promotions(adds):
    recovery=[];ordinary=[]
    for op in adds:
        if op.get("kind")==KIND:
            recovery.append(op)
        elif "kind" not in op and "recovery_event" not in op and "decision" not in op:
            ordinary.append(op)
        else:
            raise ValueError("unrecognized promotion operation")
    return recovery,ordinary

def materialize(candidate,state,entry):
    if candidate.get("decision")!="shadow_only_pending_recovery_transaction":
        raise ValueError("invalid shadow recovery")
    h=candidate["host"]
    row=state["domains"][h]; obs=state["recovery_observations"][h]
    return dict(kind=KIND,host=h,rule="full:"+h,operation_id=entry["operation_id"],
                state_row_sha256=digest(row),recovery_state_sha256=digest(obs),
                registry_entry_sha256=digest(entry),cycles=candidate["cycles"],reasons=candidate["reasons"],
                recovery_event=recovery_event(entry,obs["last_cycle"],digest(dict(cycles=candidate["cycles"],reasons=candidate["reasons"]))))

def validate_operation(op,state,cycle,*,base_main=None,seeds=None,traffic=None):
    required={"kind","host","rule","operation_id","state_row_sha256","recovery_state_sha256",
              "registry_entry_sha256","cycles","reasons","recovery_event"}
    if not isinstance(op,dict) or set(op)!=required or op["kind"]!=KIND:
        raise ValueError("invalid recovery operation schema")
    h=op["host"]
    row=state["domains"].get(h,{})
    obs=state.get("recovery_observations",{}).get(h,{})
    rs=op["cycles"]; reasons=op["reasons"]; event=op["recovery_event"]
    if (not isinstance(h,str) or not valid_host(h) or compacted(h) or op["rule"]!="full:"+h
            or row.get("quarantine_status")!="excluded" or row.get("parking_shadow_only") is not False
            or row.get("rule_type")!="full:" or row.get("retirement_operation_id")!=op["operation_id"]
            or op["operation_id"] in state.get("recovery_applied",{})
            or digest(row)!=op["state_row_sha256"] or digest(obs)!=op["recovery_state_sha256"]
            or obs.get("status")!="ready_for_recovery" or obs.get("operation_id")!=op["operation_id"]
            or obs.get("last_cycle")!=cycle or obs.get("receipts")!=rs or len(rs)!=2 or not consecutive(h,rs)
            or rs[-1]["cycle_key"]!=cycle or (base_main is not None and rs[-1]["source_sha"]!=base_main)
            or not isinstance(reasons,list) or not reasons or reasons!=sorted(set(reasons))
            or not set(reasons)<=set(rs[0]["reasons"])&set(rs[1]["reasons"])):
        raise ValueError("missing current recovery proof")
    if seeds is not None and traffic is not None:
        actual=current_reasons(h,rs[0],seeds,traffic)&current_reasons(h,rs[1],seeds,traffic)
        if set(reasons)!=actual:
            raise ValueError("recovery relevance changed")
    expected=dict(operation_id=op["operation_id"],restored_on=cycle,evidence_sha256=digest(dict(cycles=rs,reasons=reasons)))
    if event!=dict(expected,recovery_id=digest(expected)):
        raise ValueError("recovery event identity mismatch")
    return obs

def apply_registry(reg,ops,cycle,root):
    out=reg
    for op in ops:
        h=op["host"]; entry=out["domains"].get(h,{})
        if (entry.get("status")!="retired" or entry.get("rule")!="full:"+h
                or entry.get("operation_id")!=op["operation_id"] or digest(entry)!=op["registry_entry_sha256"]
                or op["rule"]!=entry["rule"] or op["recovery_event"]!=recovery_event(entry,cycle,digest(dict(cycles=op["cycles"],reasons=op["reasons"])))
                or set(conflicts(out,op["rule"]))!={h}):
            raise ValueError("recovery registry identity or scope mismatch")
        for p in ("local/ru.txt","data/v11-approved-effective-ru.txt"):
            for raw in (root/p).read_text(encoding="utf-8").splitlines():
                value=raw.split("#",1)[0].strip().lower()
                if value in {h,"full:"+h,"domain:"+h,"domain-full,"+h,"domain-suffix,"+h}:
                    raise ValueError("recovery source already present")
        out=restored(out,h,op["recovery_event"])
    return out

def mark_recovered(state,op,cycle,commit,stamp,*,base_main=None):
    obs=validate_operation(op,state,cycle,base_main=base_main)
    state.setdefault("recovery_applied",{})[op["operation_id"]]=dict(
        host=op["host"],rule=op["rule"],operation_id=op["operation_id"],recovery_event=deepcopy(op["recovery_event"]),
        observation=deepcopy(obs),reasons=deepcopy(op["reasons"]),applied_commit=commit,applied_at=stamp)
    del state["recovery_observations"][op["host"]]

def applied_matches(state,op,commit):
    result=state.get("recovery_applied",{}).get(op.get("operation_id"),{})
    return (result.get("host")==op.get("host") and result.get("rule")==op.get("rule")
            and result.get("applied_commit")==commit and result.get("recovery_event")==op.get("recovery_event")
            and result.get("reasons")==op.get("reasons")
            and result.get("observation",{}).get("receipts")==op.get("cycles"))
