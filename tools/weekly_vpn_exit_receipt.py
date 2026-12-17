"""Content-addressed, independently checked raw canary evidence per exit."""
import hashlib
import json
import re
import time
from datetime import datetime
from pathlib import Path

from weekly_vpn_canary import CONTROLS, evaluate, valid_receipt

MAX_BYTES = 4 * 1024 * 1024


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


def verify_receipt_canary(receipt):
    """Recompute the raw controls after native receipt identity/window admission."""
    summaries = {}
    for phase in ("pre", "post"):
        row = receipt[phase]
        computed = evaluate(row["raw"])
        supplied = {k: row[k] for k in ("status", "passed", "controls")}
        if canonical(computed) != canonical(supplied):
            raise ValueError("canary summary differs from raw evidence")
        summaries[phase] = computed
    if not valid_receipt(summaries):
        raise ValueError("VPN_EXIT_DEGRADED")
