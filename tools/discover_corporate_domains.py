#!/usr/bin/env python3
"""Audit-only corporate domain discovery from public first-party TLS/CSP artifacts.

No DIRECT writes, no registration/WHOIS inference, no API keys, no candidate HTTP
requests. The matching CORE_CORPORATE ASN map is from the pinned GeoIP v41 release.
"""
from __future__ import annotations

import argparse
import csv
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
from html.parser import HTMLParser
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import time
from datetime import datetime, timezone, date
from urllib.parse import urlsplit, urljoin
from verify_service_tls import pinned, RU_ROOT_SHA256, RU_SUB_SHA256
from weekly_vpn_plan import COMPACT_ROOTS
from research_exclusions import BANNED, excluded_target
from discovery_graph import DiscoveryGraph, rotate_inventory, atomic_json, load_denylist, matches_suffix
from discovery_sources import dns_dependencies, document_hosts, valid_etag, MAX_DOCUMENT
from corporate_ct import CircuitBreaker, incremental_ct, query_ct, parse_ct, MAX_QUERIES, CTUnavailable, daily_seeds, CT_WALL_BUDGET, CT_QUERY_DEADLINE, oversized_certificate

CORE_CLASS = "CORE_CORPORATE"
IP_ORIGINS = re.compile(r"\bAS(\d+)\b", re.IGNORECASE)
DOMAIN_RE = re.compile(r"(?=.{1,253}$)[a-z0-9-]+(?:\.[a-z0-9-]+)+$")
ALLOWED_CSP = {"img-src", "script-src", "style-src", "connect-src",
               "media-src", "font-src", "worker-src"}
FIELDS = ["domain", "signals", "seeds", "evidence", "public_dns_ips",
          "matched_core_asns", "matched_core_groups", "dns_checked"]
USER_AGENT = "GeoSiteCorporateAudit/1.0 (review-only; no automatic routing)"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def normalize_domain(name: str) -> str | None:
    name = name.strip().strip(".").lower()
    if not name or "*" in name or any(c in name for c in " /\\\t\n\r"):
        return None
    try:
        name = name.encode("idna").decode("ascii")
        # Literal IPs are not domain names and must never be suggested as
        # new positive suffixes.
        ipaddress.ip_address(name)
        return None
    except ValueError:
        pass
    except UnicodeError:
        return None
    if not DOMAIN_RE.fullmatch(name):
        return None
    if any(len(x) > 63 or x.startswith("-") or x.endswith("-")
           for x in name.split(".")):
        return None
    return name


def candidate_domain(raw: str) -> str | None:
    """Extract exact public host tokens. A wildcard is never widened to apex."""
    raw = raw.strip().strip("'\"")
    if not raw or raw.startswith(("'", "*.", "data:", "blob:", "about:")):
        return None
    if "://" in raw:
        try:
            u = urlsplit(raw)
            if u.scheme not in ("https", "http", "wss", "ws") or not u.hostname:
                return None
            host = u.hostname
        except ValueError:
            return None
    else:
        if "/" in raw:
            return None
        host = raw.split(":", 1)[0]
    return normalize_domain(host)


NONPUBLIC_TLDS = {"local", "localhost", "internal", "invalid", "test", "example", "onion", "arpa"}


def is_valid_seed(name: str) -> bool:
    return (normalize_domain(name) == name and not name.rsplit(".", 1)[-1].isdigit()
            and name.rsplit(".", 1)[-1] not in NONPUBLIC_TLDS
            and not any(name == x or name.endswith("." + x) for x in BANNED))


def is_target(name: str) -> bool:
    return is_valid_seed(name) and name.rsplit(".", 1)[-1] not in COMPACT_ROOTS and not excluded_target(name)


def rank(item):
    name, data = item
    weights = {"TLS_SAN": 5, "CT_SAN": 4, "HTML_PRECONNECT": 2,
               "HTTPS_REDIRECT": 2, "CSP": 1, "CSP_REPORT_ONLY": 0,
               "HTML_CANONICAL": 2, "ASSETLINKS": 2, "MANIFEST": 1,
               "DNS_CNAME": 1, "DNS_HTTPS": 1, "DNS_SVCB": 1}
    return (-max(weights[x] for x in data["signals"]), -len(data["seeds"]), name)


def collection_status(successes, total, errors):
    if not successes:
        return "no_seed_data"
    return "complete" if successes == total and not errors else "partial"


def read_policy(path: Path) -> dict[int, tuple[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.reader(stream, delimiter="\t"))
    if not rows or rows[0][:3] != ["ASN", "EXCEPTION_CLASS", "COMPANY_GROUP"]:
        raise ValueError("invalid GeoIP corporate ASN policy header")
    policy: dict[int, tuple[str, str]] = {}
    for row in rows[1:]:
        if not row or not row[0].strip():
            continue
        if len(row) != 4 or not re.fullmatch(r"AS\d+", row[0]):
            raise ValueError(f"invalid ASN policy row: {row!r}")
        asn = int(row[0][2:])
        if row[1] not in ("CORE_CORPORATE", "SHARED_INFRA") or asn in policy:
            raise ValueError(f"invalid/duplicate ASN classification AS{asn}")
        policy[asn] = (row[1], row[2])
    if len([x for x in policy.values() if x[0] == CORE_CLASS]) < 10:
        raise ValueError("CORE_CORPORATE policy unexpectedly small")
    return policy


def read_core_prefixes(path: Path, policy: dict[int, tuple[str, str]]):
    """Exact ipverse origin prefixes: 1.2.3.0/24 # AS123,AS456."""
    out = []
    seen = set()
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        prefix, marker, origins_text = line.partition("#")
        if not marker:
            raise ValueError(f"missing origin evidence on prefix line {line_no}")
        network = ipaddress.ip_network(prefix.strip(), strict=True)
        if network.prefixlen == 0 or network in seen:
            raise ValueError(f"invalid/duplicate exact prefix on line {line_no}")
        seen.add(network)
        origins = {int(x) for x in IP_ORIGINS.findall(origins_text)}
        if not origins or not origins.issubset(policy):
            raise ValueError(f"unknown/missing origin on prefix line {line_no}")
        core = {x for x in origins if policy[x][0] == CORE_CLASS}
        if not core:
            raise ValueError(f"shared-only prefix in CORE snapshot at line {line_no}")
        out.append((network, core))
    if not out:
        raise ValueError("empty CORE prefix snapshot")
    return out


def load_seeds(path: Path):
    result = []
    seen = set()
    for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        parts = raw.split("\t")
        if len(parts) != 2 or not parts[0].strip():
            raise ValueError(f"invalid seed row {n}")
        host = normalize_domain(parts[1])
        if not host or not is_valid_seed(host) or host in seen:
            raise ValueError(f"duplicate/invalid seed host at line {n}")
        seen.add(host)
        result.append((parts[0].strip(), host))
    if not result or len(result) > 42:
        raise ValueError("expected 1-42 curated seed hosts")
    return result


def safe_public_ip(ip):
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return (ip.is_global and not ip.is_multicast and not ip.is_reserved
            and not ip.is_loopback and not ip.is_link_local and not ip.is_private
            and ip != ipaddress.ip_address("168.63.129.16")
            and not (isinstance(ip, ipaddress.IPv6Address) and (ip.sixtofour or ip.teredo)))


from pipeline_telemetry import COUNTERS


def public_dns_ips(host: str) -> list[str]:
    COUNTERS.add("dns")
    try:
        found = {addr[4][0] for addr in socket.getaddrinfo(host, 443,
                 type=socket.SOCK_STREAM)}
    except (socket.gaierror, OSError):
        return []
    result = []
    for text in found:
        try:
            ip = ipaddress.ip_address(text.split("%", 1)[0])
        except ValueError:
            continue
        if safe_public_ip(ip):
            result.append(str(ip))
    return sorted(set(result), key=lambda x: (ipaddress.ip_address(x).version, x))


class Preconnects(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hosts: set[str] = set()
        self.canonicals: set[str] = set()

    def handle_starttag(self, tag, attrs):
        if tag != "link":
            return
        attributes = dict(attrs)
        rel = (attributes.get("rel") or "").lower().split()
        if "canonical" in rel and attributes.get("href"):
            self.canonicals.add(attributes["href"])
        if "preconnect" not in rel:
            return
        host = candidate_domain(attributes.get("href") or "")
        if host:
            self.hosts.add(host)


def parse_csp(headers: dict[str, str]) -> list[tuple[str, str, str]]:
    signals = []
    for key, kind in (("content-security-policy", "CSP"),
                      ("content-security-policy-report-only", "CSP_REPORT_ONLY")):
        for policy in headers.get(key, "").split("\n"):
            for directive in policy.split(";"):
                parts = directive.strip().split()
                if not parts or parts[0].lower() not in ALLOWED_CSP:
                    continue
                for token in parts[1:]:
                    domain = candidate_domain(token)
                    if domain:
                        signals.append((domain, kind, parts[0].lower()))
    return signals


CA_DIR = Path(__file__).resolve().parent / "utls-probe" / "certs"
UNKNOWN_AUTHORITY = {2, 18, 19, 20, 21}
MAX_REDIRECTS = 2


def russian_context():
    # Isolated trust store; require a chain to the pinned self-signed root,
    # never allow the intermediate alone to terminate verification.
    root = pinned(CA_DIR / "russian_trusted_root_ca.pem", RU_ROOT_SHA256)
    sub = pinned(CA_DIR / "russian_trusted_sub_ca.pem", RU_SUB_SHA256)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.verify_flags &= ~getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
    context.hostname_checks_common_name = False
    context.load_verify_locations(cadata=(root + sub).decode("ascii"))
    return context


def checked_url(url):
    if len(url) > 2048 or any(ord(c) <= 32 or ord(c) >= 127 or c == chr(92) for c in url):
        raise ValueError("unsafe redirect URL")
    u = urlsplit(url)
    if (u.scheme != "https" or u.username is not None or u.password is not None
            or u.port not in (None, 443) or not u.hostname or not is_valid_seed(u.hostname)):
        raise ValueError("unsafe HTTPS redirect")
    return u


def _probe_hop(url, deadline, context, *, document=False, etag=None):
    u = checked_url(url)
    host = u.hostname
    resolved = public_dns_ips(host)
    if not resolved or any(not safe_public_ip(ipaddress.ip_address(ip)) for ip in resolved):
        raise OSError("seed does not resolve to public IP")
    errors = []
    for ip in resolved[:3]:
        trust = context
        for attempt in range(2):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("seed budget exhausted")
            try:
                # Dial the validated numeric IP; never resolve again. Verify
                # the URL hostname, not the IP, for both trust stores.
                COUNTERS.add("tcp")
                with socket.create_connection((ip, 443), timeout=min(remaining, 3)) as tcp:
                    tcp.settimeout(max(0.001, min(3, deadline - time.monotonic())))
                    COUNTERS.add("tls")
                    with trust.wrap_socket(tcp, server_hostname=host) as conn:
                        conn.settimeout(max(0.001, min(3, deadline - time.monotonic())))
                        cert = conn.getpeercert()
                        sans = [name for typ, name in cert.get("subjectAltName", []) if typ == "DNS"]
                        if not sans:
                            raise ssl.SSLError("missing DNS SAN")
                        path = u.path or "/"
                        if u.query:
                            path += "?" + u.query
                        if etag is not None and not valid_etag(etag):
                            raise ValueError("invalid cached ETag")
                        conditional = f"If-None-Match: {etag}\r\n" if etag else ""
                        accept = "application/json, application/manifest+json" if document else "text/html"
                        request = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                                   f"User-Agent: {USER_AGENT}\r\n"
                                   f"Accept: {accept}\r\n{conditional}Connection: close\r\n\r\n")
                        COUNTERS.add("http")
                        conn.sendall(request.encode("ascii"))
                        response = http.client.HTTPResponse(conn)
                        response.begin()
                        if response.status in (301, 302, 303, 307, 308):
                            location = response.getheader("Location")
                            if not location:
                                raise ValueError("redirect without Location")
                            return sans, {"x-geosite-connected-ip": ip}, b"", location
                        headers = {"x-geosite-connected-ip": ip}
                        if document:
                            headers["status"] = str(response.status)
                            tag = response.getheader("ETag")
                            if valid_etag(tag):
                                headers["etag"] = tag
                            ctype = response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
                            if response.status == 304:
                                return sans, headers, b"", None
                            if response.status != 200 or ctype not in ("application/json", "application/manifest+json"):
                                return sans, headers, b"", None
                            body = response.read(MAX_DOCUMENT + 1)
                            if len(body) > MAX_DOCUMENT:
                                raise ValueError("official document exceeds byte budget")
                            return sans, headers, body, None
                        for key, value in response.getheaders():
                            k = key.lower()
                            if k in ("content-security-policy", "content-security-policy-report-only"):
                                headers[k] = headers.get(k, "") + "\n" + value[:16000]
                        content_type = response.getheader("Content-Type", "")
                        body = response.read(96000) if "html" in content_type.lower() else b""
                        return sans, headers, body, None
            except ssl.SSLCertVerificationError as exc:
                errors.append(f"TLS verify {exc.verify_code}")
                if attempt == 0 and exc.verify_code in UNKNOWN_AUTHORITY:
                    trust = russian_context()
                    continue
                break
            except (OSError, http.client.HTTPException) as exc:
                errors.append(type(exc).__name__)
                break
    raise OSError("all HTTPS seed endpoints failed: " + ",".join(errors))


def probe_seed(host: str, timeout: float) -> tuple[list[str], dict[str, str], bytes]:
    """Keep independently verified seed metadata even if a later hop fails."""
    url = "https://" + host + "/"
    deadline = time.monotonic() + 3 * timeout
    context = ssl.create_default_context()
    context.hostname_checks_common_name = False
    original_sans = []
    original_ip = None
    redirects = []
    denylist = load_denylist()

    def result(headers, body, warning=None):
        if original_ip:
            headers["x-geosite-seed-ip"] = original_ip
        headers["x-geosite-verified-redirect"] = ",".join(redirects)
        headers["x-geosite-final-url"] = url
        if warning:
            headers["x-geosite-probe-warning"] = warning
        return original_sans, headers, body

    for hop in range(MAX_REDIRECTS + 1):
        try:
            sans, headers, body, location = _probe_hop(url, deadline, context)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            if not hop:
                raise
            # A failed subsequent hop cannot invalidate an earlier verified
            # certificate, and must not contribute its own evidence.
            return result({}, b"", f"redirect hop {hop}: {type(exc).__name__}")
        if hop == 0:
            original_sans = sans
            original_ip = headers.get("x-geosite-connected-ip")
        else:
            redirects.append(checked_url(url).hostname)
        if location is None:
            return result(headers, body)
        if hop == MAX_REDIRECTS:
            return result({}, b"", "HTTPS redirect limit exceeded")
        try:
            if any(ord(c) <= 32 or ord(c) >= 127 or c == chr(92) for c in location):
                raise ValueError("unsafe redirect Location")
            current_host = checked_url(url).hostname
            url = urljoin(url, location)
            next_host = checked_url(url).hostname
            # Never follow a third-party compact target or a shared CDN/parking
            # pivot. Same-host path navigation is not a discovery hop.
            if next_host != current_host and (any(matches_suffix(current_host, suffix) for suffix in denylist)
                    or next_host.rsplit(".", 1)[-1] in COMPACT_ROOTS
                    or any(matches_suffix(next_host, suffix) for suffix in denylist)
                    or excluded_target(next_host)):
                return result({}, b"", "redirect target excluded from traversal")
        except ValueError:
            return result({}, b"", "unsafe HTTPS redirect")
    raise AssertionError("unreachable")

def official_metadata(seed, timeout, cache):
    """Only fixed paths on the checked-in seed; no document redirects or
    arbitrary candidate requests. ETag entries store normalized hosts only."""
    evidence, warnings = dns_dependencies(seed, normalize_domain)
    result = [(target, kind, f"{kind} TargetName of {seed}") for target, kind in evidence]
    updates = {}
    context = ssl.create_default_context()
    context.hostname_checks_common_name = False
    for path, kind in (("/.well-known/assetlinks.json", "ASSETLINKS"),
                       ("/manifest.json", "MANIFEST")):
        key = seed + path
        previous = cache.get(key, {})
        if not isinstance(previous, dict):
            previous = {}
        tag = previous.get("etag")
        if not valid_etag(tag):
            tag = None
        try:
            url = "https://" + seed + path
            _, headers, body, location = _probe_hop(url, time.monotonic()+timeout, context,
                                                   document=True, etag=tag)
            if location:
                continue
            if headers.get("status") == "304" and tag:
                names = previous.get("hosts", [])
                if (not isinstance(names, list) or len(names)>100
                        or any(not isinstance(name, str) or not is_valid_seed(name) for name in names)):
                    raise ValueError("invalid cached official document")
            elif headers.get("status") in ("404", "410"):
                updates[key] = None
                continue
            elif body:
                names = document_hosts(body, kind, url, checked_url)
                if valid_etag(headers.get("etag")):
                    updates[key] = {"etag":headers["etag"], "hosts":names}
                else:
                    updates[key] = None
            else:
                continue
            result.extend((name, kind, f"{kind} document of {seed}") for name in names)
        except (OSError, ValueError, http.client.HTTPException):
            warnings.append(kind + " unavailable")
    return sorted(set(result)), warnings, updates


def core_matches(ips: list[str], prefixes, policy) -> tuple[list[str], list[str]]:
    matched = set()
    for raw in ips:
        address = ipaddress.ip_address(raw)
        for network, asns in prefixes:
            if address in network:
                # Defence in depth: reject SHARED_INFRA even if an unsafe
                # caller supplied mixed or unvalidated origin evidence.
                matched.update(a for a in asns if policy[a][0] == CORE_CLASS)
    return ([f"AS{a}" for a in sorted(matched)],
            sorted({policy[a][1] for a in matched}))


def discover(seeds, prefixes, policy, timeout: float, max_candidates: int,
             max_dns: int, probe=probe_seed, resolver=public_dns_ips,
             inventory=(), max_inventory_dns=0, workers=1, ct_query=None, max_ct=0, ct_day=None, ct_budget=CT_WALL_BUDGET, clock=time.monotonic, covered=None, exclusion_counts=None, discovery_counts=None, graph=None, discovery_state=None, metadata=None, advance_inventory=True, seed_ips=None):
    graph = graph if graph is not None else DiscoveryGraph([(group, host) for group, host in seeds if is_valid_seed(host)])
    incremental = discovery_state is not None
    discovery_state = discovery_state if discovery_state is not None else {}
    discovered: dict[str, dict[str, set[str]]] = {}
    errors: list[dict[str, str]] = []
    successes = 0
    covered = covered or (lambda _: False)
    skipped_compact = set()
    skipped_covered = set()
    skipped_policy = set()
    eligible_names=set()
    candidate_observations=0

    def eligible_target(name):
        nonlocal candidate_observations
        candidate_observations+=1
        # Seed validity is intentionally separate: compact roots may be
        # curated discovery sources but never research targets.
        if name.rsplit(".", 1)[-1] in COMPACT_ROOTS:
            skipped_compact.add(name)
            return False
        if excluded_target(name):
            skipped_policy.add(name)
            return False
        if not is_target(name):
            return False
        if covered(name):
            skipped_covered.add(name)
            return False
        eligible_names.add(name)
        return True

    ct_seeds = []
    ct_cursors = discovery_state.setdefault("ct_cursors", {})
    if not isinstance(ct_cursors, dict):
        raise ValueError("invalid CT cursor map")
    eligible_ct=daily_seeds((seed for _,seed in seeds if is_valid_seed(seed)),ct_day) if ct_day else None
    def inspect(item):
        group, seed = item
        if not is_valid_seed(seed):
            return group, seed, None, "invalid or excluded seed"
        try:
            return group, seed, probe(seed, timeout), None
        except (OSError, ValueError) as exc:
            return group, seed, None, f"{type(exc).__name__}: {str(exc)[:130]}"

    # Concurrency is bounded and applies exclusively to checked-in seed names.
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(inspect, seeds))
    doc_cache = discovery_state.setdefault("documents", {})
    if not isinstance(doc_cache, dict):
        raise ValueError("invalid document cache")
    # A six-seed daily shard bounds incremental network overhead independently
    # of the full seed inventory. No candidate HTTP requests are issued.
    meta_results = {}
    if metadata:
        chosen_meta = [(group, seed) for group, seed, fetched, error in results
                       if not error and not graph.shared(seed)
                       and (eligible_ct is None or seed in eligible_ct)][:MAX_QUERIES]
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for (_, seed), value in zip(chosen_meta, pool.map(
                    lambda item: metadata(item[1], timeout, doc_cache), chosen_meta)):
                meta_results[seed] = value
        for seed, (items, warnings, updates) in sorted(meta_results.items()):
            for key, value in sorted(updates.items()):
                if value is None:
                    doc_cache.pop(key, None)
                else:
                    doc_cache[key] = value
            errors.extend({"seed": seed, "error": warning} for warning in warnings)
    for group, seed, fetched, error in results:
        if error:
            errors.append({"seed": seed, "error": error})
            continue
        sans, headers, body = fetched
        if seed_ips is not None and headers.get("x-geosite-seed-ip"):
            seed_ips[seed] = [headers["x-geosite-seed-ip"]]
        successes += 1
        if warning := headers.get("x-geosite-probe-warning"):
            errors.append({"seed": seed, "error": "HTTPS: " + warning})
        if eligible_ct is None or seed in eligible_ct:
            if not graph.shared(seed):
                ct_seeds.append((group,seed))
        evidence = []
        try:
            shared = oversized_certificate(sans, normalize_domain)
        except (OSError, ValueError) as exc:
            errors.append({"seed": seed, "error": "SAN: " + str(exc)})
            shared = True
        for domain in ([] if shared else sans[:100]):
            name = candidate_domain(domain)
            if name:
                evidence.append((name, "TLS_SAN", f"TLS SAN of {seed}"))
        # Verified redirect edges retain their actual source, not a flattened
        # seed-to-final-host shortcut which could bypass the depth guard.
        previous_host = seed
        redirect_rows = []
        for name in headers.get("x-geosite-verified-redirect", "").split(","):
            if name and name != previous_host:
                eligible = eligible_target(name)
                if graph.observe(previous_host, name, "HTTPS_REDIRECT") and eligible:
                    redirect_rows.append((name, "HTTPS_REDIRECT", f"verified HTTPS redirect from {previous_host}"))
                previous_host = name
        page_evidence = []
        for name, source, directive in parse_csp(headers):
            page_evidence.append((name, source, f"{directive} header of {previous_host}"))
        if body:
            parser = Preconnects()
            try:
                parser.feed(body.decode("utf-8", errors="ignore"))
                page_evidence.extend((n, "HTML_PRECONNECT", f"preconnect from {previous_host}")
                                     for n in parser.hosts)
                origin = headers.get("x-geosite-final-url", "https://" + previous_host + "/")
                for href in sorted(parser.canonicals)[:32]:
                    try:
                        canonical = checked_url(urljoin(origin, href)).hostname
                    except ValueError:
                        continue
                    page_evidence.append((canonical, "HTML_CANONICAL", f"canonical from {previous_host}"))
            except ValueError:
                pass
        if seed in meta_results:
            evidence.extend(meta_results[seed][0])
        accepted = list(redirect_rows)
        for origin, observations in ((seed, evidence), (previous_host, page_evidence)):
            for name, kind, detail in observations:
                eligible = eligible_target(name)
                if graph.observe(origin, name, kind) and eligible:
                    accepted.append((name, kind, detail))
        for name, kind, detail in accepted:
            cell = discovered.setdefault(name, {"signals": set(), "seeds": set(),
                                               "evidence": set()})
            cell["signals"].add(kind)
            cell["seeds"].add(seed + " (" + group + ")")
            cell["evidence"].add(detail)
    # Only successful, exact curated seeds are eligible for CT. The fixed
    # six-query budget is independent of number of returned names.
    # Reserve enough report rows for all incremental CT observations.
    # A high-water mark must not skip names dropped by candidate ranking.
    ct_capacity = max_candidates - min(max_inventory_dns, max_dns, max_candidates)
    ct_limit = min(max_ct, MAX_QUERIES, ct_capacity) if incremental else min(max_ct, MAX_QUERIES)
    ct_page_quota = min(100, max(1, ct_capacity // max(1, ct_limit)))
    if ct_query and ct_limit:
        def ct_inspect(item):
            group,seed=item
            try:
                raw = ct_query(seed)
                if incremental:
                    names, cursor = incremental_ct(raw, seed, normalize_domain, ct_cursors.get(seed), limit=ct_page_quota)
                    return group, seed, names, None, cursor
                return group,seed,parse_ct(raw,seed,normalize_domain),None,None
            except (OSError,ValueError,TimeoutError,subprocess.SubprocessError) as exc:
                detail=str(exc) if isinstance(exc,CTUnavailable) else type(exc).__name__
                return group,seed,[],detail,None
        # Start queries in deterministic order; after three consecutive
        # failures do not contact crt.sh again during this cycle. Existing
        # independently verified live TLS SANs remain the free fallback.
        deadline=clock()+ct_budget
        breaker = CircuitBreaker()
        # Rotate the start of each weekday shard independently of the
        # provider high-water mark. A breaker/timeout at the front must not
        # permanently starve the tail of a shard. This scheduling hint is
        # deliberately allowed to advance on failure; certificate cursors aren't.
        shard_key = str(ct_day.weekday()) if ct_day else "all"
        schedule = discovery_state.setdefault("ct_schedule", {})
        if not isinstance(schedule, dict):
            raise ValueError("invalid CT scheduling cursor")
        groups = {seed:group for group, seed in ct_seeds}
        chosen_names, _ = rotate_inventory(groups, ct_limit,
                                          schedule.get(shard_key, ""))
        chosen = [(groups[seed], seed) for seed in chosen_names]
        for group, seed in chosen:
            if breaker.open:
                errors.append({"seed":seed,"error":"CT: circuit open; live SAN fallback"})
                continue
            if deadline-clock()<CT_QUERY_DEADLINE+1:
                errors.append({"seed":"daily-shard","error":"CT: budget exhausted"})
                break
            schedule[shard_key] = seed
            group,seed,names,error,cursor = ct_inspect((group,seed))
            breaker.record(error is None)
            if error:
                errors.append({"seed":seed,"error":"CT: "+error})
            elif cursor is not None:
                ct_cursors[seed] = cursor
            for name in names:
                eligible = eligible_target(name)
                if not graph.observe(seed, name, "CT_SAN") or not eligible:
                    continue
                cell=discovered.setdefault(name,{"signals":set(),"seeds":set(),"evidence":set()})
                cell["signals"].add("CT_SAN")
                cell["seeds"].add(seed+" ("+group+")")
                cell["evidence"].add("CT co-SAN with exact verified seed "+seed)
    # Prefer certificate evidence before weak page dependencies.
    eligible = sorted({name for name in inventory if eligible_target(name)})
    eligible = [name for name in eligible if not graph.shared(name)]
    reserved = min(max_inventory_dns, max_dns, max_candidates, len(eligible))
    # No excluded or already routed name may enter the bounded candidate list.
    selected, cursor = rotate_inventory(eligible, reserved, discovery_state.get("inventory_cursor", ""))
    selected_set = set(selected)
    ordered = sorted(((name, data) for name, data in discovered.items() if name not in selected_set),
                     key=lambda item: (("CT_SAN" not in item[1]["signals"]) if incremental else False, rank(item)))[:max_candidates-reserved]
    lookups = [name for name, _ in ordered[:max_dns-reserved]]
    for name in selected:
        existing = discovered.get(name, {"signals": set(), "seeds": set(), "evidence": set()})
        data = {key: set(values) for key, values in existing.items()}
        data["signals"].add("EXTERNAL_INVENTORY")
        data["evidence"].add("Unreviewed upstream inventory (DNS only)")
        ordered.append((name, data))
        lookups.append(name)
    if incremental:
        emitted = {name for name, _ in ordered}
        if any(name not in emitted and "CT_SAN" in data["signals"] for name, data in discovered.items()):
            raise ValueError("incremental CT page exceeds reserved report quota")
    with ThreadPoolExecutor(max_workers=workers) as pool:
        ips_by_name = dict(zip(lookups, pool.map(resolver, lookups)))
    if advance_inventory:
        discovery_state["inventory_cursor"] = cursor
    rows = []
    for domain, data in ordered:
        checked = domain in ips_by_name
        ips = ips_by_name.get(domain, [])
        asns, groups = core_matches(ips, prefixes, policy)
        if domain in selected_set:
            graph.inventory(domain)
        graph.infrastructure(domain, ips, asns)
        rows.append({
            "domain": domain,
            "signals": ",".join(sorted(data["signals"])),
            "seeds": "; ".join(sorted(data["seeds"])),
            "evidence": "; ".join(sorted(data["evidence"])),
            "public_dns_ips": ",".join(ips),
            "matched_core_asns": ",".join(asns),
            "matched_core_groups": ",".join(groups),
            "dns_checked": "yes" if checked else "no",
        })
    if exclusion_counts is not None:
        exclusion_counts.update(compact_roots_skipped=len(skipped_compact),
                                covered_dns_skipped=len(skipped_covered),
                                reviewed_policy_skipped=len(skipped_policy))
    if discovery_counts is not None:
        discovery_counts.update(candidate_observations=candidate_observations,
                                unique_eligible_candidates=len(eligible_names))
    return sorted(rows, key=lambda x: x["domain"]), errors, successes, len(discovered)


def append_asn_observations(rows, graph, state, seed_ips, args, categories):
    """Bridge the Go ASN sampler into the existing review-only graph/queue."""
    from augment_weekly_vpn_plan import read_reviews
    from fetch_official_endpoints import level0
    reviews = read_reviews(args.asn_reviews)
    observed = dict(seed_ips)
    for row in rows:
        observed.setdefault(row["domain"], []).extend(filter(None, row["public_dns_ips"].split(",")))
    result = subprocess.run([str(args.asn_discovery), "asn-discovery", str(args.asn_policy),
                             str(args.asn_prefixes), str(args.covered_dat), str(args.asn_reviews),
                             "data/shared-infra-denylist.txt"],
                            input=json.dumps({"observed": observed, "cursor": state.get("asn_cursor", ""),
                                              "day": args.ct_day.isoformat()}),
                            text=True, capture_output=True, check=True, timeout=55)
    evidence = json.loads(result.stdout)
    COUNTERS.add("dns", evidence["dns"])
    admitted = 0
    for item in evidence.pop("candidates"):
        host = item["domain"]
        if host in observed or not is_target(host) or graph.shared(host) or level0(host, categories, reviews, BANNED):
            continue
        graph.inventory(host)
        graph.infrastructure(host, [item["ip"]], [item["asn"]])
        rows.append(dict(domain=host, signals="ASN_PTR_FORWARD", seeds="",
                         evidence=f"PTR + matching forward DNS: {item['ip']} ({item['asn']}, {item['prefix']})",
                         public_dns_ips=item["ip"], matched_core_asns=item["asn"],
                         matched_core_groups=item["group"], dns_checked="yes"))
        observed[host] = [item["ip"]]
        admitted += 1
    state["asn_cursor"] = evidence["cursor"]
    evidence["admitted"] = admitted
    rows.sort(key=lambda row: row["domain"])
    return evidence


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--seeds", type=Path, required=True)
    ap.add_argument("--core-prefixes", type=Path, required=True)
    ap.add_argument("--asn-policy", type=Path, required=True)
    ap.add_argument("--asn-discovery", type=Path)
    ap.add_argument("--asn-prefixes", type=Path)
    ap.add_argument("--asn-reviews", type=Path)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--status", type=Path, required=True)
    ap.add_argument("--graph", type=Path)
    ap.add_argument("--discovery-state", type=Path)
    ap.add_argument("--no-advance-inventory", action="store_true")
    ap.add_argument("--timeout", type=float, default=4)
    ap.add_argument("--max-candidates", type=int, default=200)
    ap.add_argument("--max-dns", type=int, default=80)
    ap.add_argument("--inventory", type=Path)
    ap.add_argument("--covered-dat", type=Path)
    ap.add_argument("--max-inventory-dns", type=int, default=25)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--max-ct",type=int,default=0)
    ap.add_argument("--ct-day",type=date.fromisoformat,default=datetime.now(timezone.utc).date())
    args = ap.parse_args()
    if (not 1 <= args.timeout <= 10 or not 1 <= args.max_candidates <= 500
            or not 0 <= args.max_dns <= 200 or not 0 <= args.max_inventory_dns <= 60
            or not 1 <= args.workers <= 4 or not 0 <= args.max_ct <= MAX_QUERIES):
        ap.error("discovery budget outside allowed bounds")
    if args.asn_discovery and (not args.asn_prefixes or not args.asn_reviews or not args.covered_dat
                               or args.max_candidates < 8 or args.max_dns < 8):
        ap.error("ASN discovery requires full prefixes, reviews, DAT and room for eight rows")
    inventory = set()
    if args.inventory:
        with args.inventory.open(encoding="utf-8") as stream:
            for line in stream:
                if name := normalize_domain(line):
                    inventory.add(name)
    policy = read_policy(args.asn_policy)
    prefixes = read_core_prefixes(args.core_prefixes, policy)
    seeds = load_seeds(args.seeds)
    covered = None
    if args.covered_dat:
        from build_geosite_srs import parse_dat
        from routing_assertions import matches
        categories = parse_dat(args.covered_dat, go_binary=args.asn_discovery)
        covered = lambda host: any(matches(host, categories[cat]) for cat in ("RU", "BLOCK"))
    discovery_state = {}
    if args.discovery_state and args.discovery_state.is_file():
        from discovery_cursor_artifact import decode, MAX_BYTES
        if args.discovery_state.stat().st_size > MAX_BYTES:
            raise ValueError("discovery cursor exceeds size limit")
        discovery_state = decode(args.discovery_state.read_bytes())
        if not isinstance(discovery_state, dict) or discovery_state.get("schema_version") != 1:
            raise ValueError("invalid discovery cursor version")
        cursor = discovery_state.get("inventory_cursor", "")
        if not isinstance(cursor, str) or (cursor and not is_valid_seed(cursor)):
            raise ValueError("invalid inventory cursor")
        for key in ("ct_cursors", "documents", "ct_schedule"):
            if not isinstance(discovery_state.get(key, {}), dict):
                raise ValueError("invalid discovery cursor map")
        if any(key not in {"0","1","2","3","4","5","6","all"} or not isinstance(value, str)
               or not is_valid_seed(value) for key,value in discovery_state.get("ct_schedule", {}).items()):
            raise ValueError("invalid CT scheduling cursor")
        for cursor in discovery_state.get("ct_cursors", {}).values():
            if (not isinstance(cursor, dict) or
                    type(cursor.get("entry_id", 0)) is not int or cursor.get("entry_id", 0)<0):
                raise ValueError("invalid CT watermark")
        # Drop state for removed seeds; bounded even after years of edits.
        known = {host for _, host in seeds}
        discovery_state["ct_cursors"] = {key:value for key,value in discovery_state.get("ct_cursors", {}).items()
                                          if key in known}
        keys = {host+path for host in known for path in ("/.well-known/assetlinks.json", "/manifest.json")}
        discovery_state["documents"] = {key:value for key,value in discovery_state.get("documents", {}).items()
                                        if key in keys}
    discovery_state["schema_version"] = 1
    graph = DiscoveryGraph(seeds)
    exclusion_counts = {}; discovery_counts = {}
    seed_ips = {}
    reserve = 8 if args.asn_discovery else 0
    rows, errors, successes, total = discover(seeds, prefixes, policy, args.timeout,
                                               args.max_candidates - reserve, args.max_dns - reserve,
                                               inventory=inventory,
                                               max_inventory_dns=args.max_inventory_dns,
                                               workers=args.workers, ct_query=query_ct, max_ct=args.max_ct,ct_day=args.ct_day, covered=covered, exclusion_counts=exclusion_counts,discovery_counts=discovery_counts,graph=graph,discovery_state=discovery_state,metadata=official_metadata,advance_inventory=not args.no_advance_inventory, seed_ips=seed_ips)
    asn_evidence = None
    if args.asn_discovery:
        asn_evidence = append_asn_observations(rows, graph, discovery_state, seed_ips, args, categories)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS, delimiter="\t", lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    collection_state = collection_status(successes, len(seeds), errors)
    status = {
        "mode": "AUDIT_ONLY_NEVER_IMPORT",
        "collection_state": collection_state,
        "seeds_configured": len(seeds), "seeds_successful": successes,
        "seed_https_warnings": [row for row in errors if row["error"].startswith("HTTPS: ")],
        **exclusion_counts, **discovery_counts,
        **dict(source_run=os.getenv('GITHUB_RUN_ID'),source_sha=os.getenv('GITHUB_SHA'),source_attempt=os.getenv('GITHUB_RUN_ATTEMPT')),
        "operation_counts": COUNTERS.snapshot(),
        "observed_domain_count": total, "rows": len(rows),
        "policy_asns": len(policy),
        "shared_infra_asns": sum(role == "SHARED_INFRA" for role, _ in policy.values()),
        "core_asns": sum(role == CORE_CLASS for role, _ in policy.values()),
        "core_prefix_count": len(prefixes),
        "core_prefix_sha256": sha256(args.core_prefixes),
        "asn_policy_sha256": sha256(args.asn_policy),
        "seed_sha256": sha256(args.seeds),
        "seed_groups": len({group for group, _ in seeds}),
        "inventory_prefiltered": len(inventory),
        "inventory_cursor_advanced": not args.no_advance_inventory,
        "discovery_graph": {"nodes": len(graph.nodes), "edges": len(graph.edges)},
        "inventory_dns_checked": sum("EXTERNAL_INVENTORY" in row["signals"].split(",") for row in rows),
        "dns_checked": sum(row["dns_checked"] == "yes" for row in rows),
        "errors": errors,
        "ct_warnings": [row for row in errors if row["error"].startswith("CT: ")],
        "ct_cycle_key":args.ct_day.isoformat(),"ct_query_limit":args.max_ct,"ct_wall_budget_seconds":CT_WALL_BUDGET,
        "limits": {"max_candidates": args.max_candidates, "max_dns": args.max_dns,
                   "max_inventory_dns": args.max_inventory_dns, "workers": args.workers},
    }
    if asn_evidence is not None:
        status["asn_discovery"] = asn_evidence
    args.status.write_text(json.dumps(status, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
                           encoding="utf-8")
    if args.graph:
        atomic_json(args.graph, graph.artifact())
    if args.discovery_state:
        atomic_json(args.discovery_state, discovery_state)
    print(f"CORPORATE_DISCOVERY seeds={successes}/{len(seeds)} found={total} "
          f"rows={len(rows)} dns_checked={status['dns_checked']} "
          f"core_prefixes={len(prefixes)} mode=audit-only")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
