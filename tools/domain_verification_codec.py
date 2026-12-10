"""Lossless storage codec for quarantine State.

Schema 3 is a storage envelope, not a new evidence or promotion policy.
Every reader must expand to the original logical State before validation,
row hashing, receipt checks, transitions or promotion.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re

from domain_verification_state import validate

REF_KEY="$core_snapshot_sha256"
SHA=re.compile(r"[0-9a-f]{64}")
MAX_BYTES=16*1024*1024
MAX_DEPTH=64
MAX_OBJECTS=20000


def canonical(value):
    return json.dumps(value,sort_keys=True,ensure_ascii=True,allow_nan=False,
                      separators=(",",":")).encode("ascii")+b"\n"


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def require(ok,message):
    if not ok:
        raise ValueError(message)


def unique_object(pairs):
    result={}
    for k,v in pairs:
        require(k not in result,"duplicate JSON key")
        result[k]=v
    return result


def parse(raw):
    require(0<len(raw)<=MAX_BYTES,"state bytes exceed limit")
    return json.loads(raw,object_pairs_hook=unique_object,
                      parse_constant=lambda v: (_ for _ in ()).throw(ValueError("nonfinite JSON value")))


def encode(state):
    validate(state)
    require(type(state["schema_version"]) is int and state["schema_version"] in (1,2),
            "invalid logical state version")
    require(len(canonical(state))<=MAX_BYTES,"expanded state exceeds size limit")
    objects={}
    def walk(value,depth=0,inside_snapshot=False):
        require(depth<=MAX_DEPTH,"state nesting exceeds limit")
        if isinstance(value,dict):
            require(REF_KEY not in value,"reserved storage reference in logical state")
            result={}
            for k,v in value.items():
                if k=="core_snapshot" and isinstance(v,dict):
                    # Walk first to reject reserved references inside evidence.
                    require(not inside_snapshot,"nested core snapshot")
                    walk(v,depth+1,True)
                    key=digest(v)
                    require(key not in objects or canonical(objects[key])==canonical(v),
                            "snapshot hash collision")
                    objects[key]=v
                    require(len(objects)<=MAX_OBJECTS,"snapshot table exceeds limit")
                    result[k]={REF_KEY:key}
                else:
                    result[k]=walk(v,depth+1,inside_snapshot)
            return result
        if isinstance(value,list):
            return [walk(v,depth+1,inside_snapshot) for v in value]
        return value
    body=walk(state)
    return dict(schema_version=3,encoding="core-snapshot-sha256-v1",
                logical_sha256=digest(state),state=body,core_snapshots=objects)


def decode(envelope):
    require(isinstance(envelope,dict) and set(envelope)=={
        "schema_version","encoding","logical_sha256","state","core_snapshots"},
        "invalid state envelope")
    require(type(envelope["schema_version"]) is int and envelope["schema_version"]==3
            and envelope["encoding"]=="core-snapshot-sha256-v1","unsupported storage version")
    objects=envelope["core_snapshots"]
    require(isinstance(objects,dict) and len(objects)<=MAX_OBJECTS,"invalid snapshot table")
    for key,value in objects.items():
        require(SHA.fullmatch(key) and isinstance(value,dict) and digest(value)==key,
                "invalid snapshot digest")
    # Bound expanded output before building a potentially huge in-memory tree.
    sizes={k:len(canonical(v)) for k,v in objects.items()}
    budget=MAX_BYTES
    used=set()
    def walk(value,depth=0,field=None):
        nonlocal budget
        require(depth<=MAX_DEPTH,"state nesting exceeds limit")
        budget-=1
        if isinstance(value,dict):
            if REF_KEY in value:
                require(field=="core_snapshot" and set(value)=={REF_KEY},
                        "reference outside core_snapshot")
                key=value[REF_KEY]
                require(isinstance(key,str) and key in objects,"unknown snapshot reference")
                budget-=sizes[key]
                require(budget>=0,"expanded state exceeds size limit")
                used.add(key)
                # A fresh independent object per occurrence, never alias rows.
                return parse(canonical(objects[key]))
            result={}
            for k,v in value.items():
                budget-=len(canonical(k))+1
                result[k]=walk(v,depth+1,k)
            return result
        if isinstance(value,list):
            return [walk(v,depth+1) for v in value]
        budget-=len(canonical(value))
        require(budget>=0,"expanded state exceeds size limit")
        return value
    state=walk(envelope["state"])
    require(budget>=0 and len(canonical(state))<=MAX_BYTES,"expanded state exceeds size limit")
    require(used==set(objects),"unused snapshot objects")
    require(digest(state)==envelope["logical_sha256"],"logical state digest mismatch")
    validate(state)
    # Re-encoding must reproduce the exact canonical representation. This
    # excludes hidden references, inline duplicate evidence and extra objects.
    require(canonical(encode(state))==canonical(envelope),"noncanonical state envelope")
    return state


def read_state(raw):
    """Read supported storage versions as unchanged logical State."""
    value=parse(raw)
    require(isinstance(value,dict),"invalid state document")
    version=value.get("schema_version")
    require(type(version) is int and version in (1,2,3),"unsupported state storage version")
    if version==3:
        return decode(value)
    return validate(value)


def storage_version(raw):
    """Validate full storage before reporting its version."""
    value=parse(raw)
    read_state(raw)
    return value["schema_version"]


def serialize(state,*,version=None):
    """Offline conversion; production writers stay on their current policy."""
    validate(state)
    version=state["schema_version"] if version is None else version
    require(version in (state["schema_version"],3),"cannot change logical schema")
    stored=encode(state) if version==3 else state
    raw=(json.dumps(stored,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
    require(canonical(read_state(raw))==canonical(state),"serialization roundtrip mismatch")
    return raw


def configured_storage(state, mode=None):
    """Explicit opt-in; expanded is the rollback default. No logical changes."""
    mode = os.environ.get("GEOSITE_STATE_STORAGE", "expanded") if mode is None else mode
    if mode not in ("expanded", "compact"):
        raise ValueError("GEOSITE_STATE_STORAGE must be expanded or compact")
    return 3 if mode == "compact" and state["schema_version"] == 2 else state["schema_version"]


def serialize_configured(state):
    return serialize(state, version=configured_storage(state))


def convert_file(source,destination,*,compact):
    """Read-only input, exclusive new output; no Git or remote writes."""
    require(source.is_file() and not source.is_symlink()
            and 0<source.stat().st_size<=MAX_BYTES,"invalid state input")
    raw=source.read_bytes()
    state=read_state(raw)
    result=serialize(state,version=3 if compact else state["schema_version"])
    with destination.open("xb") as stream:
        stream.write(result)
    return dict(source_bytes=len(raw),destination_bytes=len(result),
                logical_sha256=digest(state),storage_version=3 if compact else state["schema_version"])


def compare(state):
    envelope=encode(state)
    restored=decode(parse(canonical(envelope)))
    require(canonical(restored)==canonical(state),"lossless roundtrip failed")
    old=len((json.dumps(state,sort_keys=True,indent=2)+"\n").encode())
    new=len((json.dumps(envelope,sort_keys=True,indent=2)+"\n").encode())
    return dict(domains=len(state["domains"]),original_bytes=old,encoded_bytes=new,
                saved_bytes=old-new,unique_core_snapshots=len(envelope["core_snapshots"]),
                logical_sha256=digest(state),roundtrip=True,authorization=False)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("state",type=Path)
    p.add_argument("--output",type=Path)
    modes=p.add_mutually_exclusive_group()
    modes.add_argument("--compact",action="store_true")
    modes.add_argument("--expand",action="store_true")
    a=p.parse_args()
    if a.compact or a.expand:
        if not a.output:
            p.error("conversion requires a new --output path")
        print("STATE_CONVERSION "+json.dumps(convert_file(a.state,a.output,compact=a.compact),sort_keys=True))
        raise SystemExit(0)
    if a.output:
        p.error("--output requires --compact or --expand")
    require(a.state.is_file() and not a.state.is_symlink() and
            0<a.state.stat().st_size<=MAX_BYTES,"invalid state input")
    print("STATE_CODEC "+json.dumps(compare(read_state(a.state.read_bytes())),sort_keys=True))
