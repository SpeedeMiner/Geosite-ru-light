"""Bounded exact-domain Certificate Transparency discovery, never routing proof."""
import json
import re
import subprocess
from urllib.parse import urlencode

MAX_QUERIES=6
MAX_BYTES=2*1024*1024
MAX_NAMES=100

class CTUnavailable(ValueError):
    """Safe diagnostic: no remote body, no URL or token in warnings."""

def query_ct(seed):
    # No arbitrary organization query or broad wildcard search. Only a
    # verified curated seed is sent to the fixed public CT endpoint.
    url="https://crt.sh/?"+urlencode({"q":seed,"output":"json"})
    result=subprocess.run(["curl","-q","--fail","--silent","--show-error","--proto","=https",
                           "--noproxy","*","--connect-timeout","3","--max-time","8",
                           "--max-filesize",str(MAX_BYTES),"--write-out","\n%{http_code}",url],
                          capture_output=True,check=False,timeout=10)
    body,sep,status=result.stdout.rpartition(b"\n")
    if result.returncode or status!=b"200":
        code=status.decode("ascii") if re.fullmatch(rb"[0-9]{3}",status) else "000"
        raise CTUnavailable("HTTP "+code if code!="000" else "curl exit "+str(result.returncode))
    if not sep or len(body)>MAX_BYTES:
        raise CTUnavailable("response too large or missing status")
    return json.loads(body)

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
        names={normalize(x) for x in raw.splitlines() if "*" not in x}
        # Require exact seed in the same certificate entry. No wildcard
        # expansion, no inferred owner from common_name or issuer.
        if seed not in names:
            continue
        found.update(n for n in names if n and n!=seed)
    return sorted(found)[:MAX_NAMES]
