"""Compatibility boundary for native, evidence-only certificate discovery."""
import json
import subprocess

MAX_QUERIES=6
CT_WALL_BUDGET=22
CT_QUERY_DEADLINE=10
MAX_BYTES=2*1024*1024
MAX_NAMES=100
MAX_CERT_ROOTS=50

class CTUnavailable(ValueError):
    """Safe diagnostic: no remote body, no URL or token in warnings."""


def _native(operation, *, timeout=CT_QUERY_DEADLINE, **request):
    from locked_geosite_inputs import locked_cli
    try:
        result = subprocess.run([locked_cli()[1], "corporate-ct", operation],
                                input=json.dumps(request), text=True, capture_output=True,
                                timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        raise CTUnavailable("native CT command failed") from exc
    if result.returncode:
        raise CTUnavailable(result.stderr.strip().removeprefix("ERROR: "))
    return json.loads(result.stdout)


def daily_seeds(seeds, day):
    return set(_native("shard", names=list(seeds), day=day.isoformat()))


def schedule_ct(seeds, cursor, cursors, incremental, limit, page_quota, budget, *, fixtures=None):
    from pipeline_telemetry import COUNTERS
    request = dict(seeds=list(seeds), cursor=cursor, cursors=cursors, incremental=incremental,
                   limit=limit, page_quota=page_quota, budget_seconds=budget)
    operation = "schedule"
    if fixtures is not None:
        operation = "schedule-replay"
        request["fixtures"] = fixtures
    try:
        result = _native(operation, timeout=budget + CT_QUERY_DEADLINE + 1, **request)
    except CTUnavailable:
        COUNTERS.incomplete(("ct",))
        raise
    COUNTERS.add("ct", len(result["attempted"]))
    return result


# normalize is retained for compatibility; native CT uses the shared Go IDNA policy.
def oversized_certificate(raw_names, normalize):
    return _native("oversized", names=list(raw_names))


def parse_ct(rows, seed, normalize):
    return _native("parse", rows=rows, seed=seed)


def incremental_ct(rows, seed, normalize, previous=None, *, limit=MAX_NAMES):
    names, cursor = _native("incremental", rows=rows, seed=seed,
                            previous=previous or {}, limit=limit)
    return names, cursor
