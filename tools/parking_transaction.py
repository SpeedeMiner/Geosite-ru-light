"""Typed parking operations for isolated validation and R10.9 replay.
No network or ref writes. Production activation remains a separate gate.
"""
from hashlib import sha256
from parking_lifecycle import current_receipts, retirement_reason, valid_scope
from domain_verification_state import verified_cycle, published
from retired_domains import canonical, proposal

KIND="parking_retirement"

def split_operations(removes):
    parking=[]; unregistered=[]
    for op in removes:
        if op.get("kind")==KIND:
            parking.append(op)
        elif "kind" not in op and "registry_entry" not in op and "decision" not in op:
            unregistered.append(op)
        else:
            raise ValueError("unrecognized or shadow-only exclusion operation")
    return parking,unregistered

def materialize(candidate):
    if candidate.get("decision")!="shadow_only_pending_scope_and_transaction_acceptance":
        raise ValueError("invalid parking shadow candidate")
    op={k:v for k,v in candidate.items() if k!="decision"}
    op["kind"]=KIND
    return op

def evidence_digest(cycles,scope):
    return sha256(canonical(dict(cycles=cycles,scope=scope))).hexdigest()

def validate_operation(op,row,cycle,*,base_main=None):
    if (set(op)!={"kind","host","rule","state_row_sha256","cycles","scope","registry_entry"}
            or op.get("kind")!=KIND or op.get("host")!=row.get("domain")
            or op.get("rule")!="full:"+row["domain"] or row.get("rule_type")!="full:"
            or row.get("quarantine_status")!="ready_for_parked_exclusion"
            or row.get("parking_shadow_only") is not True or not published(row)
            or row.get("cycle_key")!=cycle or op["state_row_sha256"]!=sha256(canonical(row)).hexdigest()
            or op["cycles"]!=row.get("parking_receipts") or op["scope"]!=row.get("parking_scope")
            or not current_receipts(row,cycle,verified_cycle)
            or not valid_scope(row)
            or (base_main is not None and op["cycles"][-1].get("source_sha")!=base_main)):
        raise ValueError("parking operation missing current source-bound State proof")
    entry=op["registry_entry"]
    expected=proposal(op["host"],op["rule"],cycle,evidence_digest(op["cycles"],op["scope"]),entry["original_sources"],reason=retirement_reason(op["cycles"]))
    if entry!=expected:
        raise ValueError("parking operation registry entry mismatch")
    return entry
