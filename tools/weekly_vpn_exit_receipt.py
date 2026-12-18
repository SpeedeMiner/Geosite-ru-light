"""Content-addressed, independently checked raw canary evidence per exit."""
import json
import time

from weekly_vpn_canary import CONTROLS, evaluate

def capture(probe, asn, phase):
    start = int(time.time())
    raw = probe(list(CONTROLS))
    end = int(time.time())
    report = evaluate(raw)
    print("VPN_CANARY " + json.dumps(dict(report, asn=asn, phase=phase), sort_keys=True), flush=True)
    # Admission still reads status from the returned mapping.
    return dict(report, raw=raw, started=start, finished=end)


def make_receipt(provenance, identity, asn, address, sources, pre, post):
    return dict(provenance, **identity, vpn_asn=asn, vpn_exit_ip=address,
                verified_by_sources=sources, pre=pre, post=post)


def write_receipt(directory, receipt):
    from discovery_cursor_artifact import native
    raw = json.dumps(receipt, ensure_ascii=False, allow_nan=False).encode("utf-8")
    return json.loads(native("vpn-evidence", "receipt-write", directory, raw=raw))


def read_receipt(path):
    from discovery_cursor_artifact import native
    from parking_fingerprints import REGISTRY_PATH
    result = json.loads(native("vpn-evidence", "receipt-read", path, REGISTRY_PATH))
    return result["digest"], result["receipt"]
