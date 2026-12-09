"""Versioned, conservative parking observations. No rule authorization."""
import json
import re
from pathlib import Path
from html.parser import HTMLParser
from urllib.parse import urlsplit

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

def matches(category, values):
    result = []
    for strength in ("strong", "supporting"):
        for item in entries(category, strength):
            for value in values:
                if not isinstance(value, str):
                    continue
                needle = item["value"]
                excerpt = value[:350]
                if item["match"] == "suffix":
                    v = value.lower().rstrip(".").removeprefix("*.")
                    ok = v == needle or v.endswith("." + needle)
                elif item["match"] == "exact":
                    ok = value == needle
                else:
                    match = re.search(needle, value, re.I | re.S)
                    ok = bool(match)
                    if match:
                        excerpt = value[max(0, match.start()-40):match.end()+40][:350]
                if ok:
                    result.append({"category": category, "strength": strength,
                                   "id": item["id"], "excerpt": excerpt})
                    break
    return result

def redirect_signals(url):
    try:
        u = urlsplit(url)
        if u.scheme != "https" or not u.hostname or u.username is not None or u.password is not None or u.port not in (None,443):
            return []
        return matches("http_redirect", [u.hostname, u.path])
    except ValueError:
        return []

def confirmed_parked(signals):
    # Generic hosting, a script-only lander, and service closure are not
    # independent parking proof. Require a strong page or redirect signal
    # plus another independent category (not another marker in the same page).
    usable = [s for s in signals if s["category"] in CATEGORIES and s["id"] not in
              {"default_hosting", "lander_script", "shutdown_ru", "icq_shutdown", "lander_path"}]
    strong = {s["category"] for s in usable if s["strength"] == "strong"}
    return (len({s["category"] for s in usable}) >= 2
            and bool(strong & {"html_content", "http_redirect"}))

class VisiblePage(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hidden = []
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag in {"script","style","template","noscript"}:
            self.hidden.append(tag)

    def handle_endtag(self, tag):
        if self.hidden and tag == self.hidden[-1]:
            self.hidden.pop()

    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(data)

def page_markers(text, title=""):
    page = VisiblePage()
    page.feed(text[:65536])
    visible = " ".join((" ".join(page.parts)+" "+title).split())
    signals = matches("html_content", [visible])
    # Script-only redirects are weak and never count towards confirmation.
    signals.extend(s for s in matches("html_content", [text[:65536]])
                   if s["id"] == "lander_script" and s not in signals)
    return signals

def registry_signals(registration, host):
    # An independently checked registry result must refer to the exact apex.
    if not isinstance(registration, dict) or registration.get("registrable_domain") != host:
        return []
    rdap = registration.get("rdap")
    if not isinstance(rdap, dict) or rdap.get("status") != "registered":
        return []
    statuses = rdap.get("domain_status", [])
    return matches("registry_status", statuses) if isinstance(statuses,list) else []

def inspected_body(h):
    headers=h.get("headers") or {}
    wire=str(headers.get("content-encoding","")).strip().lower()
    return wire in ("","identity") or (wire in {"gzip","deflate"} and
        h.get("body_encoding")==wire and not h.get("error"))

def hop_signals(h):
    signals = []
    for category in ("dns_ns", "dns_cname"):
        values = h.get(category)
        if isinstance(values, list):
            signals.extend(matches(category, values))
    signals.extend(matches("ip_asn", [h.get("ip")]))
    if h.get("tls_verified") is not True:
        return signals
    # Encoded or failed responses are not inspected content.
    headers = h.get("headers") or {}
    if h.get("error") or not inspected_body(h):
        return signals
    status = h.get("http")
    if status in {301, 302, 303, 307, 308}:
        signals.extend(redirect_signals(headers.get("location", "")))
    if type(status) is int and 200 <= status < 300:
        signals.extend(page_markers(str(h.get("body_sample", "")), str(h.get("title", ""))))
    if isinstance(h.get("san"), list):
        signals.extend(matches("tls_cert", h["san"]))
    return signals
