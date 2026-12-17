"""Compatibility boundary for native, evidence-only certificate discovery."""
import json
import ctypes
import ctypes.util
from functools import lru_cache
import subprocess

MAX_QUERIES=6
CT_WALL_BUDGET=22
CT_QUERY_DEADLINE=10
MAX_BYTES=2*1024*1024
MAX_NAMES=100
MAX_CERT_ROOTS=50

class CTUnavailable(ValueError):
    """Safe diagnostic: no remote body, no URL or token in warnings."""


def _native(operation, **request):
    from locked_geosite_inputs import locked_cli
    try:
        result = subprocess.run([locked_cli()[1], "corporate-ct", operation],
                                input=json.dumps(request), text=True, capture_output=True,
                                timeout=CT_QUERY_DEADLINE)
    except subprocess.SubprocessError as exc:
        raise CTUnavailable("native CT command failed") from exc
    if result.returncode:
        raise CTUnavailable(result.stderr.strip().removeprefix("ERROR: "))
    return json.loads(result.stdout)


def daily_seeds(seeds, day):
    return set(_native("shard", names=list(seeds), day=day.isoformat()))


def query_ct(seed):
    from pipeline_telemetry import COUNTERS
    COUNTERS.add("ct")
    return _native("query", seed=seed)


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


# The provenance graph still uses the system PSL until its own migration.
# normalize is retained for compatibility; native CT uses the shared Go IDNA policy.
def oversized_certificate(raw_names, normalize):
    return _native("oversized", names=list(raw_names))


def parse_ct(rows, seed, normalize):
    return _native("parse", rows=rows, seed=seed)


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
    names, cursor = _native("incremental", rows=rows, seed=seed,
                            previous=previous or {}, limit=limit)
    return names, cursor
