#!/usr/bin/env python3
"""Read-only inventory and strict HTTPS parking evidence. Never edits routing rules."""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from hashlib import sha256
from html.parser import HTMLParser
from ipaddress import ip_address
import json
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import urlencode, urljoin, urlsplit

from build_geosite_srs import fields, parse_dat
from weekly_vpn_plan import COMPACT_ROOTS, valid_host

EXAMPLES = """xn-----6kc7adj0c9esa.com
xn----7sbaba0dc6cdn7cxcj.com
xn----7sbabae2a0bnvtsfr4loc.com
xn----7sbbab6bregnh7b8if5b.com
xn----7sbbamm1bv2bh7i.com
xn----8sbaroledu6bi7j.com
xn----8sbeoy5bze.com
xn--80aqcf7a6do.com
xn--b1aechhj6bof8g5a.site
xn--d1abkf4ap.fun""".split()
NEEDLES = set(EXAMPLES) | {"icq.com", "icq.net", "ciciq.net", "mirabilis.com"}
# Reviewed parking candidates; keep the alias inventory separate from retirement.
EXPIRY_CANDIDATES = ["showmyip.biz","showmyip.live","showmyip.site","t-atm.org","whoer.live","xn--b1aechhj6bof8g5a.site","xn--d1abkf4ap.fun", "xn--90aifd0az.shop", "xn--h1ao.site"]
from parking_fingerprints import entries, matches, confirmed_parked, redirect_signals

PARKING_IPS = {s["value"] for s in entries("ip_asn")}
PARKING_DNS_SUFFIXES = tuple(s["value"] for s in entries("dns_ns"))
PARK_HOSTS = tuple(s["value"] for s in entries("http_redirect") if s["match"]=="suffix")
MARKERS = {s["id"]: s["value"] for s in entries("html_content")}
WAF = re.compile(r"just a moment|attention required|checking your browser|verify you are human|access denied", re.I)


def ascii_host(s):
    try:
        s = s.strip().rstrip(".").lower().encode("idna").decode("ascii")
    except (UnicodeError, AttributeError):
        return ""
    return s


def unicode_host(s):
    try:
        return s.encode("ascii").decode("idna")
    except UnicodeError:
        return s


def under(name, root):
    return name == root or name.endswith("." + root)


def compacted(name):
    return name.rsplit(".", 1)[-1] in COMPACT_ROOTS


def alias_candidate(name):
    a = ascii_host(name)
    u = unicode_host(a)
    return (any(under(a, n) for n in NEEDLES) or
            bool(re.search(r"icq|аськ|айсикью|ай-си-кью", u, re.I)))


def public(value):
    try:
        ip = ip_address(value)
        return ip.is_global and not ip.is_multicast and not ip.is_reserved
    except ValueError:
        return False


def allowed_url(url, *, scheme="https"):
    u = urlsplit(url)
    host = ascii_host(u.hostname or "")
    if (scheme not in ("http", "https") or u.scheme != scheme or u.username is not None or u.password is not None or
            u.port not in (None, 443 if scheme == "https" else 80) or not valid_host(host) or compacted(host)
            or "\\" in url or any(ord(ch) < 32 for ch in url)):
        raise ValueError("unsupported, non-public or compacted redirect")
    return host


# Same public resolvers as the TCP fallback, reached via authenticated HTTPS
# when both the runner's stub and port 53 are unavailable. No resolver IP or
# guessed parking address is ever treated as a DNS answer.
DOH_RESOLVERS = (("cloudflare-dns.com", "1.1.1.1", "/dns-query"),
                 ("dns.google", "8.8.8.8", "/resolve"))
DOH_TYPES = {"A": 1, "AAAA": 28, "NS": 2, "CNAME": 5}
DNS_NAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.?\Z", re.I)


def doh_answer(raw, host, kind):
    """Accept only a matching complete DNS answer, preserve owner and TTL."""
    data = json.loads(raw)
    question = data.get("Question")
    if (not isinstance(question, list) or len(question) != 1
            or not isinstance(question[0], dict)
            or question[0].get("name", "").lower().rstrip(".") != host
            or type(question[0].get("type")) is not int or question[0]["type"] != DOH_TYPES[kind]
            or type(data.get("Status")) is not int or data["Status"] not in (0, 3)
            or data.get("TC") is not False):
        raise ValueError("unconfirmed DoH answer")
    if data["Status"] == 3:
        if data.get("Answer"):
            raise ValueError("conflicting DoH answer")
        return ";; status: NXDOMAIN\n"
    records = data.get("Answer", [])
    if not isinstance(records, list) or len(records) > 128:
        raise ValueError("invalid DoH answer inventory")
    rows = []
    owners = {host}
    for record in records:
        if not isinstance(record, dict):
            raise ValueError("invalid DoH record")
        owner, value, ttl, typ = (record.get(k) for k in ("name", "data", "TTL", "type"))
        if type(typ) is not int or typ not in (DOH_TYPES[kind], DOH_TYPES["CNAME"]):
            continue
        if (not isinstance(owner, str) or not DNS_NAME.fullmatch(owner)
                or not isinstance(value, str) or type(ttl) is not int or not 0 <= ttl <= 2147483647):
            raise ValueError("invalid DoH record")
        owner = owner.lower().rstrip(".")
        if typ in (1, 28):
            address = ip_address(value)
            if address.version != (4 if typ == 1 else 6) or not public(value):
                raise ValueError("non-public DoH address")
            value = str(address)
        else:
            if not DNS_NAME.fullmatch(value):
                raise ValueError("invalid DoH name")
            value = value.lower().rstrip(".") + "."
        rows.append((owner, ttl, typ, value))
    # Only records at the question or a reachable CNAME owner may contribute.
    # NS evidence must still have the exact original owner in expiry_review.
    for _ in range(len(rows)):
        expanded = owners | {value.rstrip(".") for owner, _, typ, value in rows
                             if owner in owners and typ == DOH_TYPES["CNAME"]}
        if expanded == owners:
            break
        owners = expanded
    return ";; status: NOERROR\n" + "".join(
        f"{owner}. {ttl} IN {kind} {value}\n"
        for owner, ttl, typ, value in rows if typ == DOH_TYPES[kind] and owner in owners)


def doh_retry(host, kind):
    for server, address, path in DOH_RESOLVERS:
        row = dict(type=kind, resolver=address, transport="https", doh_server=server)
        try:
            url = f"https://{server}{path}?" + urlencode({"name": host, "type": kind})
            p = subprocess.run(["curl", "--disable", "--noproxy", "*", "--proto", "=https",
                                "--resolve", f"{server}:443:{address}", "--connect-timeout", "3",
                                "--max-time", "5", "--max-filesize", "65536", "-fsS",
                                "-H", "Accept: application/dns-json", "-w", "\n%{http_code}", "--", url],
                               capture_output=True, text=True, timeout=7, check=False)
            if p.returncode != 0:
                row.update(exit=p.returncode, error="doh_transport")
            else:
                body, _, code = p.stdout.rpartition("\n")
                if code != "200" or len(body.encode("utf-8")) > 65536:
                    raise ValueError("invalid DoH HTTP response")
                row.update(exit=0, output=doh_answer(body, host, kind))
        except (subprocess.TimeoutExpired, OSError, ValueError, AttributeError, TypeError, UnicodeError):
            row.update(exit=9, error="doh_unconfirmed")
        yield row
        if row.get("exit") == 0:
            break


def dns(host, *, retry_ipv4=False):
    result = []
    for kind in ("A", "AAAA", "NS", "CNAME"):
        try:
            proc = subprocess.run(["dig", "+time=2", "+tries=1", "+noall", "+answer",
                                   "+comments", host, kind], capture_output=True,
                                  text=True, timeout=4, check=False)
            result.append({"type": kind, "output": proc.stdout[:8192], "exit": proc.returncode})
        except subprocess.TimeoutExpired:
            result.append({"type": kind, "error": "dns_timeout"})
    def addresses(rows):
        ips = []
        for row in rows:
            for line in row.get("output", "").splitlines():
                cells = line.split()
                if len(cells) == 5 and cells[3] in ("A", "AAAA") and public(cells[4]):
                    ips.append(cells[4])
        return list(dict.fromkeys(ips))
    ips = addresses(result)
    # Bounded fallback only for reviewed expiry candidates.
    if retry_ipv4 and not any(":" not in ip for ip in ips):
        for resolver in ("1.1.1.1", "8.8.8.8"):
            try:
                proc = subprocess.run(["dig", "@" + resolver, "+tcp", "+time=2", "+tries=1",
                                       "+noall", "+answer", "+comments", host, "A"],
                                      capture_output=True, text=True, timeout=4, check=False)
                result.append({"type": "A", "resolver": resolver, "transport": "tcp",
                               "output": proc.stdout[:8192], "exit": proc.returncode})
            except subprocess.TimeoutExpired:
                result.append({"type": "A", "resolver": resolver, "transport": "tcp",
                               "error": "dns_timeout"})
            ips = addresses(result)
            if any(":" not in ip for ip in ips):
                break
    # An A-only fallback can leave reviewed expiry diagnostics without
    # their exact NS evidence. Retry failed local NS queries over bounded TCP.
    # A successful empty NS answer (e.g. www) is not a failure.
    ns_failed=any(row["type"]=="NS" and (row.get("exit")!=0 or
                  "status: SERVFAIL" in row.get("output","") or
                  "status: REFUSED" in row.get("output","")) for row in result)
    if retry_ipv4 and ns_failed:
        for resolver in ("1.1.1.1","8.8.8.8"):
            try:
                proc=subprocess.run(["dig","@"+resolver,"+tcp","+time=2","+tries=1",
                     "+noall","+answer","+comments",host,"NS"],capture_output=True,
                     text=True,timeout=4,check=False)
                result.append(dict(type="NS",resolver=resolver,transport="tcp",
                                   output=proc.stdout[:8192],exit=proc.returncode))
                if proc.returncode==0 and ("status: NOERROR" in proc.stdout or "status: NXDOMAIN" in proc.stdout):
                    break
            except subprocess.TimeoutExpired:
                result.append(dict(type="NS",resolver=resolver,transport="tcp",error="dns_timeout"))
    if retry_ipv4 and (host in EXPIRY_CANDIDATES or
                       host.startswith("www.") and host[4:] in EXPIRY_CANDIDATES):
        for kind in ("A", "NS"):
            if kind == "A" and any(":" not in ip for ip in ips):
                continue
            previous = [row for row in result if row["type"] == kind]
            if not any(row.get("exit") == 0 and
                       any("status: " + code in row.get("output", "") for code in ("NOERROR", "NXDOMAIN"))
                       for row in previous):
                result.extend(doh_retry(host, kind))
        ips = addresses(result)
    return sorted(ips, key=lambda ip: ":" in ip), result


def dns_parking_signals(ips, evidence, *, host=None):
    result = matches("ip_asn", ips)
    for item in evidence:
        for line in item.get("output", "").splitlines():
            cells = line.split()
            if len(cells) >= 5 and cells[3] in ("NS", "CNAME"):
                if host and ascii_host(cells[0]) != ascii_host(host):
                    continue
                category = "dns_ns" if cells[3]=="NS" else "dns_cname"
                for marker in matches(category, [cells[4]]):
                    if marker not in result:
                        result.append(marker)
    return result


class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title, self.visible, self.stack = [], [], []

    def handle_starttag(self, tag, attrs):
        if tag in ("title", "script", "style", "template"):
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if tag in self.stack:
            self.stack.remove(tag)

    def handle_data(self, data):
        if "title" in self.stack:
            self.title.append(data)
        if not any(t in self.stack for t in ("script", "style", "template")):
            self.visible.append(data)


def page_signals(body, headers, final_url, code):
    raw = body.decode("utf-8", errors="replace")
    charset = re.search(r"charset\s*=\s*['\"]?([a-zA-Z0-9_-]+)",
                        headers.get("content-type", "") + " " + raw[:4096], re.I)
    if charset and charset[1].lower() in ("windows-1251", "cp1251", "koi8-r", "iso-8859-5"):
        raw = body.decode(charset[1], errors="replace")
    page = Page()
    page.feed(raw)
    title = " ".join(" ".join(page.title).split())[:300]
    visible = " ".join(" ".join(page.visible).split())
    markers = matches("html_content", [visible])
    u = urlsplit(final_url)
    if any(under(u.hostname or "", h) for h in PARK_HOSTS):
        markers.extend(redirect_signals(final_url))
    if re.search(r"/lander(?:/|$)", u.path, re.I):
        markers.extend(matches("http_redirect", [u.path]))
    ids = {m["id"] for m in markers}
    if code in (401, 403, 429, 451, 503) or WAF.search(title):
        status = "WAF_OR_RESTRICTED"
    elif not (200 <= code < 300):
        status = "HTTP_NON_SUCCESS"
    elif "icq_shutdown" in ids:
        status = "SERVICE_CLOSED_SIGNAL"
    elif ids & {"expired_ru", "expired_en"}:
        status = "EXPIRED_SIGNAL"
    elif ids & {"for_sale_en", "for_sale_ru", "parked_en", "parked_ru", "parking_host"}:
        status = "PARKING_SIGNAL"
    elif ids & {"shutdown_ru", "default_hosting", "lander_path"}:
        status = "WEAK_SIGNAL"
    elif not body or not visible:
        status = "EMPTY_OR_NON_HTML"
    else:
        status = "RESPONDED"
    return status, title, markers


def get_one(url, host, ip, directory):
    body = Path(directory) / "body"
    hdr = Path(directory) / "headers"
    body.unlink(missing_ok=True)
    hdr.unlink(missing_ok=True)
    address = "[" + ip + "]" if ":" in ip else ip
    scheme = urlsplit(url).scheme
    port = 443 if scheme == "https" else 80
    proc = subprocess.run([
        "curl", "--disable", "--noproxy", "*", "--proto", "=" + scheme,
        "--connect-timeout", "4", "--max-time", "10", "--max-filesize", "1048576",
        "--resolve", host + ":" + str(port) + ":" + address,
        "-sS", "-A", "GeoSite-read-only-audit/1.0", "-H", "Accept: text/html,*/*;q=0.5",
        "-D", str(hdr), "-o", str(body), "-w", "%{http_code}", "--", url],
        capture_output=True, text=True, timeout=13, check=False)
    headers = {}
    if hdr.exists():
        for line in hdr.read_text(encoding="iso-8859-1").splitlines():
            if line.startswith("HTTP/"):
                headers.clear()
            elif ":" in line:
                key, value = line.split(":", 1)
                if key.lower() in ("location", "content-type", "server", "content-length", "cf-mitigated"):
                    headers[key.lower()] = value.strip()[:2000]
    data = body.read_bytes() if body.exists() else b""
    return {"url": url, "ip": ip, "http": int(proc.stdout) if proc.stdout.isdecimal() else 0,
            "curl_exit": proc.returncode, "error": proc.stderr[:500], "headers": headers,
            "body_bytes": len(data), "body_sha256": sha256(data).hexdigest()}, data


def diagnostic_dns_reuse(host, previous, current, *, now):
    """Reuse only a still-valid exact-owner A/AAAA answer from this pass.

    Never use stale, non-public, redirected or contradictory DNS evidence.
    Diagnostic HTTP remains unauthenticated and cannot authorize retirement.
    """
    if not previous or previous.get("domain")!=host or previous.get("status") not in {"TRANSFER_ERROR","TLS_ERROR"}:
        return [],[]
    # Reuse is for transport/resolver failures, not an explicit negative or
    # empty successful address response.
    if any(a.get("exit")==0 and (
            "status: NXDOMAIN" in a.get("output","") or
            (a.get("type") in {"A","AAAA"} and "status: NOERROR" in a.get("output","")))
            for a in current):
        return [],[]
    try:
        stamp=datetime.fromisoformat(previous["checked_at"])
        age=(now-stamp).total_seconds()
    except (KeyError,TypeError,ValueError):
        return [],[]
    if not 0<=age<=120:
        return [],[]
    ips=[];rows=[]
    for hop in previous.get("hops",[]):
        if hop.get("url")!="https://"+host+"/":
            continue
        for a in hop.get("dns",[]):
            if a.get("type") not in {"A","AAAA"} or a.get("exit")!=0 or "status: NOERROR" not in a.get("output",""):
                continue
            valid=[]
            for line in a["output"].splitlines():
                cells=line.split()
                if (len(cells)==5 and ascii_host(cells[0])==host and cells[1].isdigit()
                        and int(cells[1])>age and cells[2]=="IN" and cells[3]==a["type"]
                        and public(cells[4])):
                    valid.append(cells[4])
            if valid:
                ips.extend(valid)
                if a not in rows: rows.append(a)
    return sorted(dict.fromkeys(ips),key=lambda ip:":" in ip),rows

def probe(host, *, retry_ipv4=False, diagnostic_http=False, previous_https=None):
    scheme = "http" if diagnostic_http else "https"
    row = {"domain": host, "unicode": unicode_host(host), "hops": [],
           "checked_at": datetime.now(timezone.utc).isoformat()}
    if diagnostic_http:
        row["diagnostic_only"] = True
        row["authenticated_transport"] = False
    url = scheme + "://" + host + "/"
    seen = set()
    try:
        with tempfile.TemporaryDirectory() as directory:
            for _ in range(5):
                target = allowed_url(url, scheme=scheme)
                if url in seen:
                    row["status"] = "REDIRECT_LOOP"
                    break
                seen.add(url)
                ips, evidence = dns(target, retry_ipv4=retry_ipv4)
                if not ips and diagnostic_http and retry_ipv4 and target==host:
                    ips,reused=diagnostic_dns_reuse(host,previous_https,evidence,now=datetime.now(timezone.utc))
                    if reused:
                        row["reused_same_pass_dns"]={"checked_at":previous_https["checked_at"],"records":reused}
                signals = dns_parking_signals(ips, evidence, host=target)
                if signals:
                    row.setdefault("dns_parking_signals", []).extend(signals)
                if not ips:
                    row["hops"].append({"url": url, "dns": evidence})
                    row["status"] = "DNS_UNCONFIRMED"
                    break
                # Prefer IPv4, then IPv6; retry one alternative endpoint on transport failure.
                for ip in ips[:2]:
                    hop, body = get_one(url, target, ip, directory)
                    hop["dns"] = evidence
                    row["hops"].append(hop)
                    if hop["http"] or hop["curl_exit"] == 0:
                        break
                code = hop["http"]
                if hop["curl_exit"] != 0:
                    row["status"] = "TLS_ERROR" if hop["curl_exit"] in (35, 51, 60) else "TRANSFER_ERROR"
                    break
                if code in (301, 302, 303, 307, 308) and hop["headers"].get("location"):
                    url = urljoin(url, hop["headers"]["location"])
                    row["redirect_target"] = url
                    if diagnostic_http:
                        # Plain HTTP evidence is untrusted; never follow its redirects.
                        row["status"] = "HTTP_REDIRECT"
                        break
                    continue
                row["status"], row["title"], row["markers"] = page_signals(body, hop["headers"], url, code)
                # Exact target DNS, not inherited parent or earlier redirect hops.
                row["confirmed_parked"] = (not diagnostic_http and 200 <= code < 300
                    and row["status"] not in {"WAF_OR_RESTRICTED", "RESPONDED"}
                    and confirmed_parked(signals + [m for m in row["markers"]
                        if m["category"]!="http_redirect" or target!=host]))
                break
            else:
                row["status"] = "REDIRECT_LIMIT"
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        row["status"] = "UNCONFIRMED"
        row["error"] = str(error)[:500]
    row.setdefault("confirmed_parked", False)
    row["final_url"] = row["hops"][-1]["url"] if row["hops"] else None
    return row


def add_rule(targets, skipped, name, category, kind, source):
    host = ascii_host(name)
    ref = {"category": category, "rule": kind + ":" + name, "source": source}
    if not valid_host(host) or compacted(host):
        skipped.append({"domain": name, "reason": "compact_root_or_invalid_host", **ref})
    elif ref not in targets[host]:
        targets[host].append(ref)


def inventory(dat, state=None, *, dat_decoder=None):
    cats = parse_dat(dat, go_binary=dat_decoder)
    if len(cats) != 18 or {"KZ", "BY", "RU-BLOCKED"} & cats.keys():
        raise ValueError("published category invariant violated")
    targets, skipped = defaultdict(list), []
    # Decoder JSON maps have no wire order. Keep evidence ordering stable
    # across both readers without changing any typed rule references.
    for cat, rules in sorted(cats.items()):
        for field, hosts in sorted(rules.items()):
            for host in hosts:
                add_rule(targets, skipped, host, cat,
                         "domain" if field == "domain_suffix" else "full", "release")
    for name in sorted(NEEDLES):
        add_rule(targets, skipped, name, "INPUT", "probe", "requested")
    if state:
        from domain_verification_codec import read_state
        for host, row in read_state(state.read_bytes())["domains"].items():
            add_rule(targets, skipped, host, "QUEUE", row["rule_type"].rstrip(":"), "state")
    for path in (Path("docs/ru-audit-unknown-2026-11-25.txt"),
                 Path("data/v11-external-domain-review.tsv"),
                 Path("data/auto-direct-traffic-candidates.tsv")):
        for line in path.read_text().splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                add_rule(targets, skipped, line.split("\t", 1)[0].strip(), "QUEUE", "probe", str(path))
    return targets, skipped, cats


def source_rule_host(line):
    """Normalize only explicit textual host/suffix rules, never regex or keyword."""
    name = line.split("#", 1)[0].strip()
    if not name:
        return ""
    tokens = name.lstrip("- ").split()
    if not tokens:
        return ""
    name = tokens[0]
    for prefix in ("domain:", "full:", "DOMAIN-SUFFIX,", "DOMAIN-FULL,", "DOMAIN,"):
        if name.lower().startswith(prefix.lower()):
            name = name[len(prefix):].split(",", 1)[0]
            break
    name = name.removeprefix("+.").removeprefix("*.").removeprefix(".")
    name = ascii_host(name)
    return name if valid_host(name) else ""


def source_candidate(name):
    host = ascii_host(name)
    return alias_candidate(name) or any(under(host, root) for root in EXPIRY_CANDIDATES)


def deprecated_icq_section(text):
    """Extract the explicit deprecated ICQ group; never use substring matches to approve removals."""
    active = False
    hosts = set()
    for raw in text.splitlines():
        if raw.strip() == "## ICQ (deprecated)":
            active = True
            continue
        if active and raw.startswith("## "):
            break
        if active:
            host = source_rule_host(raw)
            if host and not compacted(host):
                hosts.add(host)
    if not hosts:
        raise ValueError("missing explicit deprecated ICQ group")
    return hosts


def source_matches(lock_path, selected_path, hydra_path):
    lock = json.loads(lock_path.read_text())
    selected = {tuple(x.strip().lower().split("|", 1)) for x in selected_path.read_text().splitlines()
                if "|" in x}
    hydra = {tuple(x.strip().lower().split("|", 1)) for x in hydra_path.read_text().splitlines()
             if "|" in x}
    hits = []
    for source in lock["sources"]:
        path = Path(source["output"])
        if sha256(path.read_bytes()).hexdigest() != source["sha256"]:
            raise ValueError("locked source hash mismatch: " + str(path))
        if path.suffix == ".dat":
            for _, site in fields(path.read_bytes(), {1: 2}):
                cat, rows = "", []
                for key, value in fields(site, {1: 2, 2: 2}):
                    if key == 1:
                        cat = value.decode("utf-8").lower()
                    else:
                        d = dict(fields(value, {1: 0, 2: 2, 3: 2}))
                        name = d.get(2, b"").decode("utf-8")
                        if source_candidate(name):
                            rows.append((name, d.get(1, 0)))
                for name, typ in rows:
                    hits.append({"source": source["name"], "revision": source["revision"], "category": cat,
                                 "domain": name, "unicode": unicode_host(ascii_host(name)), "type": typ,
                                 "selected_ru": (source["name"], cat) in selected,
                                 "selected_hydra": (source["name"], cat) in hydra})
        else:
            for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
                name = source_rule_host(line)
                if name and source_candidate(name):
                    hits.append({"source": source["name"], "revision": source["revision"],
                                 "line": number, "raw": line, "domain": name,
                                 "selected_ru": True})
    for path in (Path("v2fly-corporate-extra-domains.txt"), Path("local/ru.txt"),
                 Path("local/block.txt"), Path("data/v11-approved-effective-ru.txt")):
        for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
            name = source_rule_host(line)
            if name and source_candidate(name):
                hits.append({"source": str(path), "line": number, "raw": line, "domain": name,
                             "selected_ru": path.name != "block.txt"})
    return hits


def recommendation(row, refs):
    # Even strong page signals do not constitute a removal approval.
    if row["status"] in ("PARKING_SIGNAL", "EXPIRED_SIGNAL", "SERVICE_CLOSED_SIGNAL"):
        if any(r["source"] == "release" and r["rule"].startswith("domain:") for r in refs):
            return "check_subdomains_and_owner"
        if any(r["source"] == "release" and r["category"] == "BLOCK" for r in refs):
            return "review_block_policy"
        return "manual_removal_candidate"
    return "retain_or_recheck"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("dat", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--state", type=Path)
    p.add_argument("--dat-decoder", type=Path)
    p.add_argument("--workers", type=int, default=48, choices=range(1, 65))
    p.add_argument("--locked-sources", action="store_true")
    args = p.parse_args()
    targets, skipped, cats = inventory(
        args.dat, args.state,
        dat_decoder=args.dat_decoder.resolve() if args.dat_decoder is not None else None)
    args.output.mkdir(parents=True, exist_ok=True)
    hits = []
    if args.locked_sources:
        group = deprecated_icq_section(Path("domain-list-community/data/mailru-group").read_text())
        policy = Path("internal/ruretired/icq.go").read_text()
        registry = {match[1] for line in policy.splitlines()
                    if (match := re.fullmatch(r'\s*"([a-z0-9.-]+)",\s*', line))}
        if group != registry:
            raise RuntimeError("deprecated ICQ group differs from reviewed policy: " +
                               json.dumps({"missing": sorted(group-registry), "extra": sorted(registry-group)}))
        hits = source_matches(Path("data/geosite-inputs.lock.json"),
                              Path("audit-selected.txt"), Path("audit-hydra.txt"))
    repo_hits = subprocess.run(["git", "grep", "-inE", "icq|аськ|айсикью|ай-си-кью|" +
                               "|".join(re.escape(n) for n in EXAMPLES), "--", "local", "data",
                               "tools", "tests", "internal", "docs", "README.md"],
                               capture_output=True, text=True, check=False)
    if repo_hits.returncode not in (0, 1):
        raise RuntimeError("git grep failed")
    (args.output / "repo-matches.txt").write_text(repo_hits.stdout)
    (args.output / "source-matches.json").write_text(json.dumps(hits, ensure_ascii=False, indent=2))
    # A compacted published suffix may hide source children. Review the actual
    # selected input rules independently before a parking exclusion is accepted.
    children = []
    for hit in hits:
        name = ascii_host(hit.get("domain", ""))
        if not (hit.get("selected_ru") or hit.get("selected_hydra")) or not valid_host(name):
            continue
        for apex in EXPIRY_CANDIDATES:
            if name != apex and under(name, apex):
                children.append({"apex": apex, "domain": name, "source": hit["source"],
                                 "category": hit.get("category")})
                add_rule(targets, skipped, name, "SOURCE", "probe", hit["source"])
    (args.output / "expiry-source-children.json").write_text(json.dumps(children, ensure_ascii=False, indent=2))
    names = sorted(targets)
    # Record known explicit child hosts, not a claim that all children have been discovered.
    descendants = defaultdict(list)
    name_set = set(names)
    for name in names:
        if not any(r["source"] == "release" for r in targets[name]):
            continue
        labels = name.split(".")
        for i in range(1, len(labels)):
            parent = ".".join(labels[i:])
            if parent in name_set:
                descendants[parent].append(name)
    counts = Counter()
    suspect = []
    with (args.output / "evidence.jsonl").open("w") as stream, ThreadPoolExecutor(max_workers=args.workers) as pool:
        for row in pool.map(probe, names):
            host = row["domain"]
            row["rules"] = targets[host]
            row["known_explicit_children"] = descendants[host]
            row["alias_candidate"] = alias_candidate(host)
            row["recommendation"] = recommendation(row, targets[host])
            counts[row["status"]] += 1
            stream.write(json.dumps(row, ensure_ascii=False) + "\n")
            if row["alias_candidate"] or row["status"] != "RESPONDED" or row.get("dns_parking_signals"):
                suspect.append(row)
            if sum(counts.values()) % 100 == 0:
                stream.flush()
                print("AUDITED", sum(counts.values()), "/", len(names), flush=True)
    summary = {"published_sha256": sha256(args.dat.read_bytes()).hexdigest(),
               "categories": {cat: sum(map(len, rules.values())) for cat, rules in sorted(cats.items())},
               "targets": len(names), "probed": sum(counts.values()), "statuses": dict(counts),
               "skipped": skipped, "source_matches": len(hits),
               "state_included": bool(args.state), "automatic_removals": 0,
               "expiry_source_children": children,
               "dns_parking_candidates": [r["domain"] for r in suspect if r.get("dns_parking_signals")]}
    if summary["probed"] != summary["targets"]:
        raise RuntimeError("incomplete target accounting")
    (args.output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2))
    (args.output / "suspects.json").write_text(json.dumps(suspect, ensure_ascii=False, indent=2))
    lines = ["# Read-only parking audit", "", "Published DAT SHA-256: " + summary["published_sha256"],
             "", f"Targets: {len(names)}; probed: {summary['probed']}; source hits: {len(hits)}.",
             "", "No automatic changes. Suffixes require independent owner and subdomain review.", "",
             "## Statuses", ""]
    lines += [f"- {k}: {v}" for k, v in sorted(counts.items())]
    lines += ["", "## Alias candidates and page signals", "",
              "| Domain | Status | HTTP | Recommendation |", "|---|---|---|---|"]
    for row in suspect:
        if row["alias_candidate"] or row["recommendation"] != "retain_or_recheck" or row.get("dns_parking_signals"):
            hop = row["hops"][-1] if row["hops"] else {}
            lines.append(f"| {row['domain']} | {row['status']} | {hop.get('http', '-')} | {row['recommendation']} |")
    (args.output / "report.md").write_text("\n".join(lines) + "\n")
    print(json.dumps({k: v for k, v in summary.items() if k != "skipped"}, ensure_ascii=False))
    # Refuse to approve this review if a previously unreviewed explicit child
    # appears in the selected input lists. No arbitrary subdomain enumeration.
    # www/mail are explicitly checked in the separate expiry follow-up job.
    reviewed_children = {(root, label + "." + root)
                         for root in EXPIRY_CANDIDATES for label in ("www", "mail")}
    unexpected = [c for c in children if (c["apex"], c["domain"]) not in reviewed_children]
    if unexpected:
        raise RuntimeError("unreviewed source child under a proposed exclusion: " + json.dumps(unexpected))


if __name__ == "__main__":
    main()
