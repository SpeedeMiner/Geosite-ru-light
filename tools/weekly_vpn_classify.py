"""Compatibility API for native bounded evidence classification; no rule authorization."""
import json
from functools import lru_cache
from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('parking_fingerprints'); REGISTRY_PATH = _w4_m.REGISTRY_PATH

TLS_TRUST_STORES = frozenset(("system", "russian_trusted_ca"))
SUCCESS = frozenset(("ALIVE_RU", "INFRA_EXPECTED"))
FAILURE = frozenset(("UNKNOWN", "DEAD"))
PROHIBITED = frozenset(("PARKED", "HTTP_ONLY", "HTTPS_INVALID", "GEO_OR_WAF_BLOCKED", "HTTPS_DOWNGRADE"))
DEGRADED = "VPN_EXIT_DEGRADED"
REASON_CODES_15 = frozenset(("active_web", "active_infrastructure", "geo_restricted",
    "active_irrelevant", "temporarily_unavailable", "waf_antibot", "auth_required",
    "dns_only_non_http", "confirmed_parked", "registration_expired", "unregistered",
    "service_closed", "service_migrated", "ownership_changed", "unknown"))


def valid_tls_trust(hop, *, required=False):
    # Also used by independent collector/parking admission for legacy receipts.
    if "tls_trust_store" not in hop:
        return not required or hop.get("tls_verified") is not True
    return (hop.get("tls_verified") is True and
            isinstance(hop["tls_trust_store"], str) and hop["tls_trust_store"] in TLS_TRUST_STORES)


def prepare(evidence, *, registration=None, reviewed_state=None):
    return dict(evidence=evidence,
                registration=registration if isinstance(registration, dict) else None,
                reviewed_state=reviewed_state if isinstance(reviewed_state, str) else "")


def native(mode, payload, *, binary=None):
    from locked_geosite_inputs import native as execute
    return json.loads(execute("vpn-evidence", mode, REGISTRY_PATH, raw=payload, go_binary=binary))


@lru_cache(maxsize=32)
def classified(binary, payload):
    return native("classify", payload, binary=binary)[0]


def result(evidence, **context):
    payload = json.dumps([prepare(evidence, **context)], ensure_ascii=True, allow_nan=False).encode()
    if len(payload) > 256 * 1024:
        return native("classify", payload)[0]
    from locked_geosite_inputs import locked_cli
    return classified(locked_cli()[1], payload)


def classify_many(observations):
    # A bounded shard normally fits in one request. Split only if escaping
    # enlarges the JSON body, without reducing the measurement batch itself.
    rows, output, size = [], [], 2
    for obs in observations:
        raw = json.dumps(prepare(obs), ensure_ascii=True, allow_nan=False).encode()
        if rows and (size + len(raw) + 1 > 16 * 1024 * 1024 or len(rows) == 128):
            output.extend(native("classify", b"[" + b",".join(rows) + b"]"))
            rows, size = [], 2
        rows.append(raw)
        size += len(raw) + 1
    if rows:
        output.extend(native("classify", b"[" + b",".join(rows) + b"]"))
    return output


def classify(evidence):
    row = result(evidence)
    return row["verdict"], row["reason"]


def reason_code(evidence, *, registration=None, reviewed_state=None):
    return result(evidence, registration=registration, reviewed_state=reviewed_state)["reason_code"]
