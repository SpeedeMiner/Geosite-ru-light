"""Versioned, conservative parking observations. No rule authorization."""
import json
import re
from pathlib import Path
from functools import lru_cache

CATEGORIES = frozenset(("dns_ns", "dns_cname", "ip_asn", "http_redirect",
                        "tls_cert", "html_content", "registry_status"))
REGISTRY_PATH = Path(__file__).resolve().parents[1] / "data" / "parking-fingerprints.json"
REGISTRY = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
if (REGISTRY.get("schema_version") != 1 or set(REGISTRY.get("categories", {})) != CATEGORIES
        or REGISTRY["categories"]["ip_asn"]["strong"]):
    raise ValueError("unsupported parking registry")
for category, strengths in REGISTRY["categories"].items():
    if set(strengths) != {"strong", "supporting"}:
        raise ValueError("invalid parking strengths")
    for strength, entries in strengths.items():
        for item in entries:
            if item["match"] not in {"suffix", "exact", "regex"}:
                raise ValueError("invalid parking matcher")
            if item["match"] == "regex":
                re.compile(item["value"], re.I | re.S)

def entries(category, strength=None):
    groups = REGISTRY["categories"][category]
    return groups[strength] if strength else groups["strong"] + groups["supporting"]

def _execute(raw):
    from discovery_cursor_artifact import native
    return json.loads(native("vpn-evidence", "parking", REGISTRY_PATH, raw=raw))


@lru_cache(maxsize=512)
def _cached(raw):
    # Cache immutable serialized results, not mutable caller-visible lists.
    return json.dumps(_execute(raw))


def _call(mode, **fields):
    raw = json.dumps(dict(mode=mode, **fields), ensure_ascii=True, allow_nan=False).encode()
    if len(raw) <= 2048:
        return json.loads(_cached(raw))
    return _execute(raw)


def matches(category, values):
    return _call("matches", category=category, values=list(values))


def redirect_signals(url):
    return _call("redirect", url=url)


def confirmed_parked(signals):
    # Historical callers may omit diagnostic excerpts.
    return _call("confirmed", signals=list(signals))


def page_markers(text, title=""):
    return _call("page", body=text[:65536], title=title)


def registry_signals(registration, host):
    if not isinstance(registration, dict):
        return []
    return _call("registry", registration=registration, host=host)


def inspected_body(h):
    return _call("inspected", hop=h)


def hop_signals(h):
    return _call("hop", hop=h)
