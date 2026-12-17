"""Bounded GET-only first-party documentation discovery. Never authorizes RU."""
import argparse
from hashlib import sha256
import http.client
from html.parser import HTMLParser
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import signal
import socket
import ssl
from urllib.parse import urljoin, urlsplit

CAP = 2 * 1024 * 1024
MAX_HOSTS = 5000
MAX_REDIRECTS = 3
TIMEOUT = 8
SOURCE_DEADLINE = 30
HOST = re.compile(r"(?<![a-zA-Z0-9_.@*-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z][a-zA-Z0-9-]{0,62}(?![a-zA-Z0-9_.-])")
SANDBOX = {"sandbox","staging","stage","test","testing","demo","dev","qa","uat","preprod","nonprod","mock","example"}
RESERVED = {"example.com","example.net","example.org","localhost","invalid","test","local","internal","arpa"}
SHA = re.compile(r"[0-9a-f]{64}")
PARSERS = {"html","markdown","json_endpoints","openapi_json"}


class SourceFailure(ValueError):
    """Stable diagnostic code; never expose response content or credentials."""
    pass


def canonical(host):
    if not isinstance(host,str):
        raise ValueError("not a hostname")
    h = host.rstrip(".").lower().encode("idna").decode("ascii")
    if len(h)>253 or not HOST.fullmatch(h):
        raise ValueError("invalid hostname")
    return h


def within(host, suffix):
    return host == suffix or host.endswith("." + suffix)


def public_ip(value):
    ip = ip_address(value)
    return (ip.is_global and not ip.is_multicast and not ip.is_reserved
            and not ip.is_loopback and not ip.is_link_local
            and not ip.is_private and not ip.is_unspecified
            and not getattr(ip,"ipv4_mapped",None)
            and not getattr(ip,"sixtofour",None)
            and not getattr(ip,"teredo",None))


def checked_url(url, allowed):
    if not isinstance(url,str) or len(url)>4096 or any(ord(c)<33 or ord(c)==127 for c in url) or "\\" in url:
        raise ValueError("invalid URL")
    u = urlsplit(url)
    if (u.scheme!="https" or u.username is not None or u.password is not None
            or u.port not in (None,443) or u.fragment or not u.hostname
            or canonical(u.hostname) not in allowed):
        raise ValueError("unapproved URL or redirect")
    return u


def resolve(host, resolver=socket.getaddrinfo):
    addresses = sorted({row[4][0] for row in resolver(host,443,type=socket.SOCK_STREAM)})
    if not addresses or any(not public_ip(ip) for ip in addresses):
        raise SourceFailure("non_public_dns")
    return addresses


class PinnedHTTPS(http.client.HTTPSConnection):
    """Connect to the already validated numeric address; keep SNI/hostname TLS."""
    def __init__(self, host, address):
        super().__init__(host,443,timeout=TIMEOUT,context=ssl.create_default_context())
        self.address = address

    def connect(self):
        raw = socket.create_connection((self.address,443),self.timeout)
        try:
            if not public_ip(raw.getpeername()[0]) or ip_address(raw.getpeername()[0]) != ip_address(self.address):
                raise ValueError("unexpected peer")
            self.sock = self._context.wrap_socket(raw,server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def bounded_body(response, cap):
    length = response.getheader("Content-Length")
    encoding = (response.getheader("Content-Encoding") or "identity").lower().strip()
    if encoding != "identity":
        raise SourceFailure("unsupported_content_encoding")
    if length is not None and (not length.isdecimal() or int(length)>cap):
        raise SourceFailure("size_cap")
    out = bytearray()
    while True:
        chunk = response.read(min(65536,cap+1-len(out)))
        if not chunk:
            break
        out.extend(chunk)
        if len(out)>cap:
            raise SourceFailure("size_cap")
    if length is not None and len(out)!=int(length):
        raise SourceFailure("truncated_response")
    return bytes(out)


def validators(entry):
    result = {}
    for key,header in (("etag","If-None-Match"),("last_modified","If-Modified-Since")):
        value = entry.get(key)
        if isinstance(value,str) and 0<len(value)<=1024 and all(32<=ord(c)<127 for c in value):
            result[header] = value
    return result


def fetch(source, previous, *, resolver=resolve, connection=PinnedHTTPS):
    url = source["url"]
    allowed = {urlsplit(url).hostname}
    # Never redirect to a different host, even another public vendor host.
    for _ in range(MAX_REDIRECTS+1):
        u = checked_url(url,allowed)
        addresses = resolver(u.hostname)
        if not addresses or any(not public_ip(ip) for ip in addresses):
            raise SourceFailure("non_public_dns")
        headers = {"User-Agent":"Geosite-RU-Light-Endpoint-Discovery/1.0",
                   "Accept-Encoding":"identity","Accept":"text/html, text/markdown, application/json, text/plain"}
        if previous.get("final_url")==url:
            headers.update(validators(previous))
        last = None
        for address in addresses[:4]:
            conn = connection(u.hostname,address)
            try:
                path = u.path or "/"
                if u.query:
                    path += "?" + u.query
                conn.request("GET",path,headers=headers)
                response = conn.getresponse()
                status = response.status
                if status in {301,302,303,307,308}:
                    location = response.getheader("Location")
                    if not location:
                        raise ValueError("redirect without location")
                    url = urljoin(url,location)
                    checked_url(url,allowed)
                    break
                if status==304:
                    if not validators(previous) or previous.get("final_url")!=url:
                        raise ValueError("unbound 304")
                    return status,None,url,previous.get("etag"),previous.get("last_modified")
                if status!=200:
                    raise SourceFailure("http_"+str(status))
                body = bounded_body(response,source["max_bytes"])
                return status,body,url,response.getheader("ETag"),response.getheader("Last-Modified")
            except (OSError,http.client.HTTPException) as error:
                last = error
            finally:
                conn.close()
        else:
            raise SourceFailure("transport_unavailable") from last
    raise SourceFailure("redirect_limit")


class Visible(HTMLParser):
    """Ignore attributes, scripts, templates and styles; do not execute markup."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hidden = []
        self.parts = []

    def handle_starttag(self,tag,attrs):
        if tag in {"script","style","template","noscript"}:
            self.hidden.append(tag)

    def handle_endtag(self,tag):
        if self.hidden and tag==self.hidden[-1]:
            self.hidden.pop()

    def handle_data(self,data):
        if not self.hidden:
            self.parts.append(data)


def parse_hosts(raw, parser, suffixes, required):
    text = raw.decode("utf-8-sig")
    if parser=="html":
        page = Visible()
        page.feed(text)
        page.close()
        if not page.parts:
            raise ValueError("no visible documentation")
        texts = page.parts
    elif parser=="markdown":
        texts = [re.sub(r"<!--.*?-->","",text,flags=re.S)]
    elif parser=="json_endpoints":
        obj = json.loads(text)
        rows = obj["endpoints"]
        if not isinstance(rows,list) or not rows:
            raise ValueError("unexpected endpoint schema")
        texts = [r["address"] for r in rows]
    elif parser=="openapi_json":
        obj = json.loads(text)
        if not isinstance(obj.get("openapi"),str) or not isinstance(obj.get("servers"),list):
            raise ValueError("unexpected OpenAPI schema")
        texts = [r["url"] for r in obj["servers"]]
    else:
        raise ValueError("unsupported parser")
    hosts = set()
    for part in texts:
        for match in HOST.finditer(part):
            h = canonical(match.group())
            if any(within(h,s) for s in suffixes):
                hosts.add(h)
            if len(hosts)>MAX_HOSTS:
                raise ValueError("host count cap")
    if not set(required)<=hosts or not hosts:
        raise SourceFailure("missing_endpoint_anchors")
    return sorted(hosts)


def validate_registry(doc):
    if doc.get("schema_version")!=1 or not isinstance(doc.get("sources"),list) or not 1<=len(doc["sources"])<=20:
        raise ValueError("invalid registry")
    seen = set()
    for row in doc["sources"]:
        if (not re.fullmatch(r"[a-z0-9-]{1,80}",row["id"]) or row["id"] in seen
                or not isinstance(row["owner"],str) or not row["owner"]
                or not isinstance(row["license_note"],str) or not row["license_note"]
                or type(row["enabled"]) is not bool or row["parser_type"] not in PARSERS
                or type(row["max_bytes"]) is not int or not 1<=row["max_bytes"]<=CAP):
            raise ValueError("invalid source")
        checked_url(row["url"],{urlsplit(row["url"]).hostname})
        for key in ("host_suffixes","required_hosts"):
            values=row[key]
            if not isinstance(values,list) or not values or len(values)>100 or any(canonical(x)!=x for x in values):
                raise ValueError("invalid parser anchors")
        if any(not any(within(h,s) for s in row["host_suffixes"]) for h in row["required_hosts"]):
            raise ValueError("anchor outside source scope")
        seen.add(row["id"])
    return doc["sources"]


def source_key(source):
    return sha256(json.dumps(source,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def validate_official_input(official,base,run,attempt,event,rolling_sha):
    """Bind exact current-run candidates to the checked-in source inventory."""
    if (official.get("schema_version")!=1 or official.get("production_authorization") is not False
            or official.get("rolling_sha256")!=rolling_sha or official.get("source_sha")!=base
            or official.get("source_run")!=run or official.get("source_attempt")!=attempt
            or official.get("event")!=event):
        raise ValueError("unbound official endpoint research")
    registry={s["id"]:s for s in validate_registry(json.loads(Path("data/official-endpoint-sources.json").read_text()))}
    sources=official["sources"]
    if not isinstance(sources,list) or len(sources)!=len(registry) or {s["id"] for s in sources}!=set(registry):
        raise ValueError("official source inventory mismatch")
    healthy={}
    for row in sources:
        source=registry[row["id"]]
        if (row["owner"]!=source["owner"] or row["url"]!=source["url"]
                or row["source_health"] not in {"healthy","degraded","disabled"}):
            raise ValueError("invalid source identity")
        if row["source_health"]=="healthy":
            if not source["enabled"] or not re.fullmatch(r"[0-9a-f]{64}",row.get("content_sha256","")):
                raise ValueError("invalid healthy source")
            healthy[row["id"]]=row
    observed=official["observed_hosts"]
    if (not isinstance(observed,list) or len(observed)>len(registry)*5000
            or observed!=sorted(set(observed)) or any(canonical(h)!=h for h in observed)):
        raise ValueError("invalid observed host inventory")
    observed=set(observed)
    candidates=official["candidates"]
    if not isinstance(candidates,list) or len(candidates)>len(observed):
        raise ValueError("invalid official candidates")
    counts={sid:0 for sid in healthy}
    seen=set()
    for row in candidates:
        h=row["host"]
        if h in seen or h not in observed or row["rule"]!="full:"+h:
            raise ValueError("invalid exact endpoint candidate")
        seen.add(h)
        provenance=row["provenance"]
        if not isinstance(provenance,list) or not provenance or len(provenance)>len(healthy):
            raise ValueError("missing endpoint provenance")
        ids=set()
        for proof in provenance:
            sid=proof["source_id"]
            source=registry.get(sid)
            if (sid in ids or sid not in healthy or not source
                    or proof["owner"]!=source["owner"] or proof["documentation_url"]!=source["url"]
                    or proof["content_sha256"]!=healthy[sid]["content_sha256"]
                    or not any(within(h,s) for s in source["host_suffixes"])):
                raise ValueError("unbound endpoint candidate provenance")
            ids.add(sid)
            counts[sid]+=1
    if any(healthy[sid]["candidates"]!=n for sid,n in counts.items()):
        raise ValueError("official candidate count mismatch")


def prior_entry(source,entry):
    try:
        if (entry["source_key"]!=source_key(source) or not SHA.fullmatch(entry["sha256"])
                or not isinstance(entry["hosts"],list) or not 1<=len(entry["hosts"])<=MAX_HOSTS
                or entry["hosts"]!=sorted(set(entry["hosts"]))
                or any(canonical(h)!=h or not any(within(h,s) for s in source["host_suffixes"]) for h in entry["hosts"])
                or not set(source["required_hosts"])<=set(entry["hosts"])):
            return {}
        checked_url(entry["final_url"],{urlsplit(source["url"]).hostname})
        return entry
    except (TypeError,ValueError,KeyError,AttributeError):
        return {}


def level0(host,categories,reviews,banned,weekly_holds=()):
    from augment_weekly_vpn_plan import forbidden
    from routing_assertions import matches
    from research_exclusions import excluded_target
    if any(within(host,s) for s in RESERVED) or SANDBOX.intersection(re.split(r"[.-]",host)):
        return "reserved_or_sandbox"
    if host in weekly_holds or excluded_target(host,banned) or forbidden(host,categories,reviews,banned):
        return "forbidden_or_compact"
    if matches(host,categories["RU"]):
        return "already_covered"
    return None


class SourceTimeout(Exception):
    pass


def timed_fetch(source, previous, transport):
    # CI Linux: a source cannot keep the serial loop indefinitely with slow
    # headers, DNS or a drip-fed body. Always restore the signal handler.
    def expired(signum,frame):
        raise SourceTimeout("source deadline")
    old = signal.signal(signal.SIGALRM,expired)
    signal.setitimer(signal.ITIMER_REAL,SOURCE_DEADLINE)
    try:
        return transport(source,previous)
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        signal.signal(signal.SIGALRM,old)


def collect(sources, cache, filter_host, *, transport=fetch):
    next_cache = {}
    reports = []
    candidates = {}
    observed_hosts = set()
    for source in sources:
        sid = source["id"]
        previous = prior_entry(source,cache.get(sid,{}))
        row = {"id":sid,"owner":source["owner"],"url":source["url"],"source_health":"disabled",
               "candidates":0,"filtered":{}}
        if not source["enabled"]:
            reports.append(row)
            continue
        try:
            status,raw,url,etag,modified = timed_fetch(source,previous,transport)
            if status==304:
                if not previous:
                    raise ValueError("304 without prior snapshot")
                entry = dict(previous)
            elif status==200:
                if not isinstance(raw,bytes) or len(raw)>source["max_bytes"]:
                    raise SourceFailure("size_cap")
                checksum=sha256(raw).hexdigest()
                hosts=previous["hosts"] if previous.get("sha256")==checksum else parse_hosts(
                    raw,source["parser_type"],source["host_suffixes"],source["required_hosts"])
                entry = dict(source_key=source_key(source),sha256=checksum,hosts=hosts,
                             final_url=url,etag=etag,last_modified=modified)
            else:
                raise ValueError("unexpected fetch status")
            # Stage per-source results; a failing source cannot contribute a
            # partial set, and 304 always re-evaluates the CURRENT policy.
            admitted=[]
            filtered={}
            for host in entry["hosts"]:
                reason=filter_host(host)
                if reason:
                    filtered[reason]=filtered.get(reason,0)+1
                else:
                    admitted.append(host)
            next_cache[sid]=entry
            observed_hosts.update(entry["hosts"])
            for host in admitted:
                candidates.setdefault(host,[]).append(dict(source_id=sid,owner=source["owner"],
                    documentation_url=source["url"],content_sha256=entry["sha256"]))
            row.update(source_health="healthy",http_status=status,content_sha256=entry["sha256"],
                       extracted=len(entry["hosts"]),candidates=len(admitted),filtered=filtered)
        except (SourceTimeout,OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,http.client.HTTPException) as error:
            # No untrusted exception body, remote content, or raw headers in
            # reports. Previous validators may be retried; stale hosts are
            # NOT emitted from a degraded source.
            if previous:
                next_cache[sid]=previous
            reason=str(error) if isinstance(error,SourceFailure) else (
                "source_timeout" if isinstance(error,SourceTimeout) else
                "dns_failure" if isinstance(error,socket.gaierror) else "fetch_or_parse_failed")
            if not re.fullmatch(r"[a-z0-9_]{1,64}",reason):
                reason="fetch_or_parse_failed"
            row.update(source_health="degraded",reason=reason)
        reports.append(row)
    return {"schema_version":1,"production_authorization":False,"sources":reports,"observed_hosts":sorted(observed_hosts),
            "candidates":[{"host":h,"rule":"full:"+h,"provenance":sorted(v,key=lambda x:x["source_id"])}
                          for h,v in sorted(candidates.items())]},next_cache


def maintenance_exclusions():
    from augment_weekly_vpn_plan import excluded_names
    from retired_domains import read, PATH
    names=excluded_names()
    if PATH.is_file():
        names=names|{h for h,row in read()["domains"].items() if row["status"]=="retired"}
    return names|{h.encode("idna").decode("ascii") for h in names}


def main():
    from augment_weekly_vpn_plan import read_reviews
    from build_geosite_srs import parse_dat
    from routing_assertions import CATEGORIES
    from weekly_vpn_plan import reviewed_weekly_holds
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("rolling",type=Path)
    p.add_argument("cache",type=Path)
    p.add_argument("output",type=Path)
    p.add_argument("--dat-decoder",type=Path)
    args=p.parse_args()
    sources=validate_registry(json.loads(Path("data/official-endpoint-sources.json").read_text()))
    cats=parse_dat(args.rolling,go_binary=args.dat_decoder.resolve() if args.dat_decoder is not None else None)
    if set(cats)!=CATEGORIES:
        raise ValueError("unexpected rolling category inventory")
    banned=maintenance_exclusions()
    reviews=read_reviews(Path("data/v11-external-domain-review.tsv"))
    cache={}
    try:
        with args.cache.open("rb") as stream:
            data=stream.read(8*CAP+1)
        if len(data)<=8*CAP:
            cached=json.loads(data)
            if isinstance(cached,dict):
                cache=cached
    except (OSError,ValueError):
        pass
    weekly_holds=reviewed_weekly_holds()
    report,updated=collect(sources,cache,lambda h:level0(h,cats,reviews,banned,weekly_holds))
    report["rolling_sha256"]=sha256(args.rolling.read_bytes()).hexdigest()
    report.update(source_run=os.getenv("GITHUB_RUN_ID"),source_attempt=os.getenv("GITHUB_RUN_ATTEMPT"),
                  source_sha=os.getenv("GITHUB_SHA"),event=os.getenv("GITHUB_EVENT_NAME"))
    args.cache.parent.mkdir(parents=True,exist_ok=True)
    args.cache.write_text(json.dumps(updated,sort_keys=True,indent=2)+"\n")
    args.output.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    for row in report["sources"]:
        print(row["id"],row["source_health"],row["candidates"],
              "extracted",row.get("extracted",0),"filtered",json.dumps(row["filtered"],sort_keys=True),
              "reason",row.get("reason","none"))
    for row in report["candidates"]:
        print("Official endpoint candidate:",row["rule"],"sources:",",".join(p["source_id"] for p in row["provenance"]))


if __name__=="__main__":
    main()
