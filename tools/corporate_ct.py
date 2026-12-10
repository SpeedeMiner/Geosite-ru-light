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


class CircuitBreaker:
    """Cycle-local consecutive failure counter, evaluated in query order."""
    def __init__(self, limit=3):
        self.limit = limit
        self.failures = 0

    @property
    def open(self):
        return self.failures >= self.limit

    def record(self, success):
        self.failures = 0 if success else self.failures + 1


def incremental_ct(rows, seed, normalize, previous=None, *, limit=MAX_NAMES):
    """Local crt.sh high-water mark; crt.sh has no stable public cursor API.

    A complete response must have valid entry IDs and timestamps. A failure,
    malformed row, or truncated result must not change the stored cursor.
    The crt.sh entry ID is the watermark, not the certificate serial (which
    is issuer-local and not necessarily monotonic). Keep not_before for audit.
    """
    if type(limit) is not int or not 1 <= limit <= MAX_NAMES:
        raise ValueError("invalid CT page quota")
    previous = previous or {}
    last = previous.get("entry_id", 0)
    if type(last) is not int or last < 0 or not isinstance(rows, list):
        raise CTUnavailable("invalid CT cursor or response")
    fresh = {}
    for row in rows:
        if not isinstance(row, dict):
            raise CTUnavailable("invalid CT row")
        entry = row.get("id")
        stamp = row.get("not_before")
        raw = row.get("name_value")
        if (type(entry) is not int or entry <= 0 or not isinstance(stamp, str)
                or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?", stamp)
                or not isinstance(raw, str) or len(raw) > 16384):
            raise CTUnavailable("incomplete CT row")
        if entry > last:
            if entry in fresh and fresh[entry] != row:
                raise CTUnavailable("conflicting CT entry")
            fresh[entry] = row
    pending = previous.get("pending_id")
    offset = previous.get("pending_offset", 0)
    if pending is not None and (type(pending) is not int or pending <= last
            or type(offset) is not int or offset < 0 or pending not in fresh):
        raise CTUnavailable("invalid or missing pending CT entry")
    if not fresh:
        return [], dict(previous)
    names = set()
    committed = dict(previous)
    committed.pop("pending_id", None)
    committed.pop("pending_offset", None)
    committed.pop("pending_sha256", None)
    # Validate the complete response before committing any cursor. A full
    # bounded page is success, not a partial failure. Resume inside a large
    # certificate without skipping unseen names or advancing its entry_id.
    for entry in sorted(fresh):
        raw_names = fresh[entry]["name_value"].splitlines()
        normalized = {normalize(x) for x in raw_names if "*" not in x}
        accepted = (sorted(n for n in normalized if n and n != seed)
                    if seed in normalized and not oversized_certificate(raw_names, normalize) else [])
        digest = hashlib.sha256("\n".join(accepted).encode("ascii")).hexdigest()
        begin = 0
        if pending == entry:
            if previous.get("pending_sha256") != digest or offset >= len(accepted):
                raise CTUnavailable("pending CT entry changed; cursor retained")
            begin = offset
        for index in range(begin, len(accepted)):
            name = accepted[index]
            if len(names) >= limit and name not in names:
                return sorted(names), dict(committed, pending_id=entry,
                                           pending_offset=index, pending_sha256=digest)
            names.add(name)
        committed = {"entry_id": entry, "not_before": fresh[entry]["not_before"]}
    return sorted(names), committed
