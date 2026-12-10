"""Bounded exact-domain Certificate Transparency discovery, never routing proof."""
import json
import ctypes
import ctypes.util
from functools import lru_cache
import hashlib
from datetime import date
import re
import subprocess
from urllib.parse import urlencode

MAX_QUERIES=6
CT_WALL_BUDGET=22
CT_QUERY_DEADLINE=10
MAX_BYTES=2*1024*1024
MAX_NAMES=100
MAX_CERT_ROOTS=50

def daily_seeds(seeds, day):
    """Stable balanced seven-day shards of the configured exact seed set.

    Hash-sort the fixed inventory before assigning slots; unsuccessful
    TLS probes do not shift another seed into today's shard.
    """
    names=sorted(set(seeds),key=lambda s:(hashlib.sha256(s.encode()).digest(),s))
    return set(names[day.weekday()::7])

class CTUnavailable(ValueError):
    """Safe diagnostic: no remote body, no URL or token in warnings."""

def query_ct(seed):
    # No arbitrary organization query or broad wildcard search. Only a
    # verified curated seed is sent to the fixed public CT endpoint.
    url="https://crt.sh/?"+urlencode({"q":seed,"output":"json"})
    from pipeline_telemetry import COUNTERS
    COUNTERS.add("ct")
    result=subprocess.run(["curl","-q","--fail","--silent","--show-error","--proto","=https",
                           "--noproxy","*","--connect-timeout","3","--max-time","8",
                           "--max-filesize",str(MAX_BYTES),"--write-out","\n%{http_code}",url],
                          capture_output=True,check=False,timeout=CT_QUERY_DEADLINE)
    body,sep,status=result.stdout.rpartition(b"\n")
    if result.returncode or status!=b"200":
        code=status.decode("ascii") if re.fullmatch(rb"[0-9]{3}",status) else "000"
        raise CTUnavailable("HTTP "+code if code!="000" else "curl exit "+str(result.returncode))
    if not sep or len(body)>MAX_BYTES:
        raise CTUnavailable("response too large or missing status")
    return json.loads(body)

@lru_cache(maxsize=1)
def _psl():
    # Ubuntu curl already depends on libpsl. Fail closed if unavailable;
    # last-two-label guessing is incorrect for e.g. co.uk.
    path = ctypes.util.find_library("psl")
    if not path:
        raise CTUnavailable("public suffix library unavailable")
    lib = ctypes.CDLL(path)
    lib.psl_builtin.restype = ctypes.c_void_p
    lib.psl_registrable_domain.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    lib.psl_registrable_domain.restype = ctypes.c_char_p
    ctx = lib.psl_builtin()
    if not ctx:
        raise CTUnavailable("public suffix data unavailable")
    return lib, ctx


def oversized_certificate(raw_names, normalize):
    lib, ctx = _psl()
    roots = set()
    for raw in raw_names:
        # Wildcards count towards co-tenancy but are never candidates.
        name = normalize(raw[2:] if raw.startswith("*.") else raw)
        if name:
            root = lib.psl_registrable_domain(ctx, name.encode("ascii"))
            roots.add(root or name.encode("ascii"))
            if len(roots) > MAX_CERT_ROOTS:
                return True
    return False


def parse_ct(rows,seed,normalize):
    if not isinstance(rows,list):
        raise ValueError("invalid CT response")
    found=set()
    for row in rows[:500]:
        if not isinstance(row,dict):
            continue
        raw=row.get("name_value")
        if not isinstance(raw,str) or len(raw)>16384:
            continue
        raw_names = raw.splitlines()
        names={normalize(x) for x in raw_names if "*" not in x}
        # Require exact seed in the same certificate entry. No wildcard
        # expansion, no inferred owner from common_name or issuer.
        if seed not in names or oversized_certificate(raw_names, normalize):
            continue
        found.update(n for n in names if n and n!=seed)
    return sorted(found)[:MAX_NAMES]
