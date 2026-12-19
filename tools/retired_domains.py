"""P1.1.2 registry model; shadow only until atomic apply and build filtering."""
from datetime import date,timedelta
from hashlib import sha256
from pathlib import Path
import json
import re
from weekly_vpn_plan import valid_host, compacted

PATH=Path("data/retired-domains.json")
REVIEW_DAYS=14
MAX_DOMAINS=20000
SHA=re.compile(r"[0-9a-f]{64}")
RULE_FIELDS={"rule","reason","status","excluded_on","next_review_on","evidence_sha256","operation_id","original_sources","history"}

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()

def checked_date(s):
    d=date.fromisoformat(s)
    if d.isoformat()!=s:
        raise ValueError("invalid registry date")
    return d

def unique_pairs(pairs):
    out={}
    for k,v in pairs:
        if k in out:
            raise ValueError("duplicate registry key")
        out[k]=v
    return out

def operation_id(host,rule,day,evidence):
    # The R10.9 transaction identity binds target commit hashes; embedding
    # it in the target tree would be circular. The journal will bind this
    # independent operation ID instead.
    return sha256(canonical(dict(host=host,rule=rule,excluded_on=day,evidence_sha256=evidence))).hexdigest()

def recovery_event(entry,day,evidence):
    if (entry["rule"].startswith("domain:") or not isinstance(day,str) or not isinstance(evidence,str)
            or checked_date(day)<checked_date(entry["next_review_on"]) or not SHA.fullmatch(evidence)):
        raise ValueError("invalid recovery evidence or scope")
    result=dict(operation_id=entry["operation_id"],restored_on=day,evidence_sha256=evidence)
    return dict(result,recovery_id=sha256(canonical(result)).hexdigest())

def validate(reg):
    if (not isinstance(reg,dict) or set(reg) not in ({"schema_version","domains"},{"schema_version","domains","completed"})
            or type(reg["schema_version"]) is not int or reg["schema_version"]!=1
            or not isinstance(reg["domains"],dict) or len(reg["domains"])>MAX_DOMAINS):
        raise ValueError("invalid retirement registry")
    completed=reg.get("completed",{})
    if not isinstance(completed,dict) or not set(completed)<=set(reg["domains"]) or any(not isinstance(v,list) or not v for v in completed.values()):
        raise ValueError("invalid completed retirement generations")
    if len(reg["domains"])+sum(map(len,completed.values()))>MAX_DOMAINS:
        raise ValueError("retirement generation cap")
    seen=set()
    for h,current in reg["domains"].items():
        previous=None
        for row in completed.get(h,[])+[current]:
            validate_entry(h,row)
            if row["operation_id"] in seen or (previous is not None and (previous["status"]!="restored" or checked_date(row["excluded_on"])<checked_date(previous["history"][0]["restored_on"])+timedelta(days=1))):
                raise ValueError("duplicate or overlapping retirement generations")
            seen.add(row["operation_id"]);previous=row
    return reg

def validate_entry(h,row):
        if (not isinstance(h,str) or not valid_host(h) or compacted(h)
                or not isinstance(row,dict) or set(row)!=RULE_FIELDS
                or row["rule"] not in {"full:"+h,"domain:"+h}
                or row["reason"] not in {"confirmed_parked","confirmed_service_closed"} or row["status"] not in {"retired","restored"}
                or not isinstance(row["evidence_sha256"],str) or not SHA.fullmatch(row["evidence_sha256"])):
            raise ValueError("invalid retired rule: "+str(h))
        day=checked_date(row["excluded_on"]); due=checked_date(row["next_review_on"])
        if due<day+timedelta(days=REVIEW_DAYS) or row["operation_id"]!=operation_id(h,row["rule"],row["excluded_on"],row["evidence_sha256"]):
            raise ValueError("invalid retirement identity or review date")
        sources=row["original_sources"]
        if (not isinstance(sources,list) or not 1<=len(sources)<=64
                or any(not isinstance(x,str) or not x or len(x)>200 for x in sources)
                or sources!=sorted(set(sources))):
            raise ValueError("missing source attribution")
        history=row["history"]
        if row["status"]=="retired":
            if history!=[]:
                raise ValueError("unexpected active retirement history")
        elif (not isinstance(history,list) or len(history)!=1 or not isinstance(history[0],dict)
                or history[0]!=recovery_event(row,history[0].get("restored_on"),history[0].get("evidence_sha256"))):
            raise ValueError("invalid restoration history")

def read(path=PATH):
    if not path.is_file() or path.is_symlink() or path.stat().st_size>16*1024*1024:
        raise ValueError("invalid registry file")
    return validate(json.loads(path.read_text(encoding="utf-8"),object_pairs_hook=unique_pairs))

def proposal(host,rule,day,evidence_sha256,sources,*,reason="confirmed_parked"):
    result=dict(rule=rule,reason=reason,status="retired",
                excluded_on=day,next_review_on=(checked_date(day)+timedelta(days=REVIEW_DAYS)).isoformat(),
                evidence_sha256=evidence_sha256,operation_id=operation_id(host,rule,day,evidence_sha256),
                original_sources=sorted(set(sources)),history=[])
    validate(dict(schema_version=1,domains={host:result}))
    return result

def retired_again(reg,host,entry):
    from copy import deepcopy
    out=deepcopy(validate(reg))
    validate_entry(host,entry)
    prior=out["domains"].get(host)
    if entry["status"]!="retired" or conflicts(out,entry["rule"]):
        raise ValueError("active retirement conflict")
    if prior:
        if prior["status"]!="restored" or checked_date(entry["excluded_on"])<checked_date(prior["history"][0]["restored_on"])+timedelta(days=1):
            raise ValueError("repeat retirement requires a fresh post-recovery cycle")
        out.setdefault("completed",{}).setdefault(host,[]).append(prior)
    out["domains"][host]=entry
    return validate(out)

def restored(reg,host,event):
    from copy import deepcopy
    out=deepcopy(validate(reg))
    row=out["domains"][host]
    if row["status"]!="retired" or event!=recovery_event(row,event["restored_on"],event["evidence_sha256"]):
        raise ValueError("invalid or duplicate recovery")
    row.update(status="restored",history=[event])
    return validate(out)

def due(reg,today,limit=40):
    validate(reg)
    d=checked_date(today)
    if type(limit) is not int or not 0<=limit<=40:
        raise ValueError("invalid review cap")
    return sorted((h for h,r in reg["domains"].items()
                   if r["status"]=="retired" and checked_date(r["next_review_on"])<=d),
                  key=lambda h:(reg["domains"][h]["next_review_on"],h))[:limit]

def conflicts(reg,rule):
    """Report overlaps, not a build filter. Never silently broaden full loss."""
    validate(reg)
    kind,sep,host=rule.partition(":")
    if not sep or kind not in {"full","domain"} or not valid_host(host):
        raise ValueError("invalid candidate rule")
    result=[]
    for h,row in sorted(reg["domains"].items()):
        if row["status"]!="retired":
            continue
        suffix=row["rule"].startswith("domain:")
        if host==h or (suffix and host.endswith("."+h)) or (kind=="domain" and h.endswith("."+host)):
            result.append(h)
    return result
