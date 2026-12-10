"""Bounded DNS and official-document provenance; never routing proof."""
import json
import re
import subprocess
from urllib.parse import urljoin

from pipeline_telemetry import COUNTERS

KINDS = ("CNAME", "HTTPS", "SVCB")
MAX_DOCUMENT = 65536
ETAG = re.compile(r'(?:W/)?"[!#-~]{0,200}"\Z')

def valid_etag(value):
    return isinstance(value, str) and bool(ETAG.fullmatch(value))

def parse_dns_answers(text, owner, kind, normalize):
    """Accept only exact-owner records; ignore additional/implicit aliases."""
    out = set()
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[2:4] != ["IN", kind]:
            continue
        if normalize(fields[0]) != owner:
            continue
        if kind == "CNAME":
            raw = fields[4]
        elif kind in ("HTTPS", "SVCB") and len(fields) >= 6 and fields[4].isdigit():
            raw = fields[5]
        else:
            continue
        target = normalize(raw)
        if target and target != owner:
            out.add(target)
    return sorted(out)[:32]

def dns_dependencies(seed, normalize):
    found = set()
    warnings = []
    for kind in KINDS:
        COUNTERS.add("dns")
        try:
            result = subprocess.run(
                ["dig", "+noall", "+answer", "+time=1", "+tries=1",
                 seed + ".", kind], capture_output=True, timeout=2,
                check=True, text=True)
            if len(result.stdout) > MAX_DOCUMENT:
                raise ValueError("DNS response too large")
            found.update((target, "DNS_" + kind)
                         for target in parse_dns_answers(result.stdout, seed, kind, normalize))
        except (OSError, subprocess.SubprocessError, ValueError):
            warnings.append("DNS_" + kind + " unavailable")
    return sorted(found), warnings

def document_hosts(body, kind, origin, checked_url):
    """Only explicitly declared URL fields, no recursive string scraping."""
    value = json.loads(body)
    urls = []
    if kind == "ASSETLINKS":
        if not isinstance(value, list):
            raise ValueError("assetlinks must be an array")
        for item in value[:100]:
            target = item.get("target") if isinstance(item, dict) else None
            if isinstance(target, dict) and target.get("namespace") == "web":
                urls.append(target.get("site"))
    elif kind == "MANIFEST":
        if not isinstance(value, dict):
            raise ValueError("manifest must be an object")
        urls.extend(value.get(key) for key in ("id", "start_url", "scope"))
        for key in ("icons", "screenshots", "shortcuts", "related_applications"):
            items = value.get(key)
            if isinstance(items, list):
                for item in items[:100]:
                    if isinstance(item, dict):
                        urls.extend(item.get(k) for k in ("src", "url"))
    else:
        raise ValueError("unknown document kind")
    found = set()
    for raw in urls:
        if not isinstance(raw, str) or not 0 < len(raw) <= 2048:
            continue
        try:
            u = checked_url(urljoin(origin, raw))
        except ValueError:
            continue
        found.add(u.hostname)
    return sorted(found)[:100]
