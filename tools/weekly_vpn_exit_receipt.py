"""Content-addressed, independently checked raw canary evidence per exit."""
import hashlib
import json
import re
import time
from datetime import datetime
from pathlib import Path

from weekly_vpn_canary import CONTROLS, evaluate, valid_receipt

MAX_BYTES = 4 * 1024 * 1024
MAX_SECONDS = 120
IDENTITY = ("source_run", "source_sha", "source_attempt", "event")


def stamp(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value):
        raise ValueError("invalid observation timestamp")
    return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())


def capture(probe, asn, phase):
    start = int(time.time())
    raw = probe(list(CONTROLS))
    end = int(time.time())
    report = evaluate(raw)
    print("VPN_CANARY " + json.dumps(dict(report, asn=asn, phase=phase), sort_keys=True), flush=True)
    # Admission still reads status from the returned mapping.
    return dict(report, raw=raw, started=start, finished=end)


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def make_receipt(provenance, identity, asn, address, sources, pre, post):
    return dict(provenance, **identity, vpn_asn=asn, vpn_exit_ip=address,
                verified_by_sources=sources, pre=pre, post=post)


def write_receipt(directory, receipt):
    raw = canonical(receipt)
    if len(raw) > MAX_BYTES:
        raise ValueError("exit receipt exceeds size limit")
    digest = hashlib.sha256(raw).hexdigest()
    with (directory / f"vpn-exit-{digest}.json").open("xb") as stream:
        stream.write(raw)
    return digest


def read_receipt(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
        raise ValueError("invalid exit receipt file")
    raw = path.read_bytes()
    if len(raw) > MAX_BYTES:
        raise ValueError("exit receipt exceeds size limit")
    digest = hashlib.sha256(raw).hexdigest()
    if path.name != f"vpn-exit-{digest}.json":
        raise ValueError("exit receipt digest mismatch")
    receipt = json.loads(raw)
    if canonical(receipt) != raw:
        raise ValueError("noncanonical exit receipt")
    return digest, receipt


def verify_receipt(receipt, binding, manifest, record):
    expected = dict(binding, **{k: manifest[k] for k in IDENTITY},
                    vpn_asn=record["vpn_asn"], vpn_exit_ip=record["vpn_exit_ip"],
                    verified_by_sources=record["verified_by_sources"])
    if set(receipt) != set(expected) | {"pre", "post"} or any(
            type(receipt.get(k)) is not type(v) or receipt.get(k) != v for k, v in expected.items()):
        raise ValueError("exit receipt identity mismatch")
    bounds = []
    summaries = {}
    for phase in ("pre", "post"):
        row = receipt[phase]
        if not isinstance(row, dict) or set(row) != {
                "status", "passed", "controls", "raw", "started", "finished"}:
            raise ValueError("invalid canary phase schema")
        start, end = row["started"], row["finished"]
        if type(start) is not int or type(end) is not int or start <= 0 or not start <= end:
            raise ValueError("invalid canary phase bounds")
        raw = row["raw"]
        if not isinstance(raw, dict) or set(raw) != set(CONTROLS):
            raise ValueError("incomplete raw canary partition")
        for host, observation in raw.items():
            if not isinstance(observation, dict) or observation.get("host") != host or not (
                    start <= stamp(observation.get("observed_at")) <= end):
                raise ValueError("canary observation outside phase")
        computed = evaluate(raw)
        supplied = {k: row[k] for k in ("status", "passed", "controls")}
        if canonical(computed) != canonical(supplied):
            raise ValueError("canary summary differs from raw evidence")
        summaries[phase] = computed
        bounds.append((start, end))
    if not valid_receipt(summaries):
        raise ValueError("VPN_EXIT_DEGRADED")
    pre, post = bounds
    if not pre[1] <= post[0] or post[1] - pre[0] > MAX_SECONDS:
        raise ValueError("invalid exit observation window")
    return pre[1], post[0]


def verify_target_window(record, bounds):
    if not bounds[0] <= stamp(record["observed_at"]) <= bounds[1]:
        raise ValueError("target observation outside canary window")
