#!/usr/bin/env python3
"""Fail-closed registry-level checks. No exclusion from recursive NXDOMAIN alone."""
from functools import wraps
import signal
import sys
import time
from contextlib import contextmanager
from functools import lru_cache
from ipaddress import ip_address
import json
import re
import socket
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit, quote
from urllib.request import build_opener, ProxyHandler, HTTPRedirectHandler, Request

from weekly_vpn_plan import valid_host, compacted

REQUEST_TIMEOUT=7

DOMAIN_TIMEOUT=45
BATCH_BUDGET=360
MAX_BATCH_HOSTS=40
_next_request={}

class RegistryDeadline(BaseException):
    """Outer wall deadline must escape broad network exception handlers."""

@contextmanager
def wall_limit(seconds, error):
    # Nested request alarms must never extend the enclosing root/batch timer.
    previous=signal.getsignal(signal.SIGALRM)
    remaining,interval=signal.getitimer(signal.ITIMER_REAL)
    if remaining and remaining<=seconds:
        yield
        return
    started=time.monotonic()
    def expired(signum,frame):
        raise error
    signal.signal(signal.SIGALRM,expired)
    signal.setitimer(signal.ITIMER_REAL,max(0.000001,seconds))
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        signal.signal(signal.SIGALRM,previous)
        if remaining:
            signal.setitimer(signal.ITIMER_REAL,max(0.000001,remaining-(time.monotonic()-started)),interval)

def request_deadline(func):
    @wraps(func)
    def bounded(*args,**kwargs):
        with wall_limit(REQUEST_TIMEOUT,TimeoutError("registry request deadline")):
            return func(*args,**kwargs)
    return bounded

def rate_limit(tld,server):
    keys=(("tld",tld),("server",server.lower().rstrip(".")))
    now=time.monotonic()
    delay=max(_next_request.get(k,now) for k in keys)-now
    if delay>0:
        time.sleep(delay)
    now=time.monotonic()
    for k in keys:
        _next_request[k]=now+1

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def public_address(value):
    addr=ip_address(value)
    return addr.is_global and not addr.is_multicast and not addr.is_reserved

@request_deadline
from pipeline_telemetry import COUNTERS


def read_https(url, limit=1048576):
    u=urlsplit(url)
    if u.scheme!="https" or not u.hostname or u.username or u.password or u.port not in (None,443):
        raise ValueError("invalid registry URL")
    # Fixed IANA bootstrap origin or a registry URL supplied by IANA.
    opener=build_opener(ProxyHandler({}),NoRedirect())
    req=Request(url,headers={"Accept":"application/rdap+json, application/json","User-Agent":"Geosite-registration-audit/1"})
    try:
        COUNTERS.add("rdap")
        with opener.open(req,timeout=REQUEST_TIMEOUT) as reply:
            data=reply.read(limit+1)
            if len(data)>limit:
                raise ValueError("registry response too large")
            return reply.status,json.loads(data)
    except HTTPError as error:
        with error:
            data=error.read(limit+1)
            if len(data)>limit:
                raise ValueError("registry response too large")
            try:
                payload=json.loads(data)
            except (ValueError,UnicodeError):
                payload={}
            return error.code,payload

@lru_cache(maxsize=1)
def bootstrap():
    status,data=read_https("https://data.iana.org/rdap/dns.json")
    if status!=200 or not isinstance(data.get("services"),list):
        raise ValueError("IANA bootstrap unavailable")
    out={}
    for suffixes,urls in data["services"]:
        safe=[u for u in urls if u.startswith("https://")]
        for suffix in suffixes:
            out[suffix.lower()]=safe
    return out

@lru_cache(maxsize=1)
def icann_psl():
    # Never interpret a private hosting suffix (e.g. github.io) as a registry.
    import publicsuffix2
    lines=Path(publicsuffix2.PSL_FILE).read_text(encoding="utf-8").splitlines()
    end=next(i for i,l in enumerate(lines) if "END ICANN DOMAINS" in l)
    return publicsuffix2.PublicSuffixList(lines[:end])

def registrable(host, *, psl=None):
    if not valid_host(host) or compacted(host):
        return None
    if psl is None:
        psl=icann_psl()
    root=psl.get_sld(host,strict=True)
    suffix=psl.get_tld(host,strict=True)
    if not root or not suffix or root==suffix or not root.endswith("."+suffix):
        return None
    return root

def parent_dns(root):
    import dns.flags
    import dns.message
    import dns.query
    import dns.rcode
    import dns.rdatatype
    import dns.resolver
    import dns.name
    parent=root.split(".",1)[1]
    resolver=dns.resolver.Resolver()
    resolver.timeout=2
    resolver.lifetime=4
    try:
        COUNTERS.add("dns")
        answer=resolver.resolve(parent,"NS",search=False)
        ns_names=sorted({str(r.target).lower().rstrip(".") for r in answer})
    except Exception as exc:
        return {"status":"inconclusive","answers":[{"error":type(exc).__name__}]}
    absent=[]; addresses=set(); evidence=[]
    conflicting=False
    # At most six independent nameserver names, one address per server.
    for server in ns_names[:6]:
        try:
            COUNTERS.add("dns")
            ips=resolver.resolve(server,"A",search=False)
            addr=next(str(x) for x in ips if public_address(str(x)) and str(x) not in addresses)
            addresses.add(addr)
            query=dns.message.make_query(root,"NS")
            query.flags &= ~dns.flags.RD
            COUNTERS.add("dns")
            reply=dns.query.udp(query,addr,timeout=3)
            if reply.flags & dns.flags.TC:
                COUNTERS.add("dns")
                reply=dns.query.tcp(query,addr,timeout=3)
            if reply.flags & dns.flags.TC:
                evidence.append({"ns":server,"ip":addr,"error":"truncated_dns_reply"})
                continue
            aa=bool(reply.flags & dns.flags.AA)
            soa=any(rr.rdtype==dns.rdatatype.SOA and rr.name==dns.name.from_text(parent) for rr in reply.authority)
            code=dns.rcode.to_text(reply.rcode())
            owner=dns.name.from_text(root)
            referral=any(rr.rdtype==dns.rdatatype.NS and rr.name==owner and len(rr)>0 for rr in reply.authority)
            authoritative_ns=aa and any(rr.rdtype==dns.rdatatype.NS and rr.name==owner and len(rr)>0 for rr in reply.answer)
            evidence.append({"ns":server,"ip":addr,"rcode":code,"aa":aa,"parent_soa":soa,"ns_referral":referral})
            if aa and reply.rcode()==dns.rcode.NXDOMAIN and soa and not reply.answer and not referral:
                absent.append(server)
            elif reply.rcode()==dns.rcode.NOERROR and (referral or authoritative_ns):
                return {"status":"delegated","answers":evidence}
            elif reply.rcode() in (dns.rcode.NOERROR,dns.rcode.NXDOMAIN):
                # NODATA, lame responses or conflicting authority cannot
                # prove registry absence. Never count them as NXDOMAIN proof.
                conflicting=True
        except Exception as exc:
            evidence.append({"ns":server,"error":type(exc).__name__})
        if len(absent)>=2 and not conflicting:
            return {"status":"absent","answers":evidence}
    return {"status":"inconclusive","answers":evidence}

def rdap(root, services):
    tld=root.rsplit(".",1)[1]
    if tld not in services:
        return {"status":"no_bootstrap"}
    urls=services[tld]
    if not urls:
        return {"status":"inconclusive","reason":"no_https_registry"}
    # Do not follow arbitrary redirects, and never turn a transport failure into absence.
    for base in urls[:3]:
        try:
            url=base.rstrip("/")+"/domain/"+quote(root,safe=".-")
            server=urlsplit(url).hostname
            if not server:
                continue
            rate_limit(tld,server)
            code,data=read_https(url)
            if code==200 and isinstance(data,dict) and data.get("objectClassName")=="domain":
                if str(data.get("ldhName","")).lower().rstrip(".")==root:
                    return {"status":"registered","url":url,"http":code}
            if code==404 and isinstance(data,dict) and data.get("errorCode")==404:
                return {"status":"absent","url":url,"http":code}
        except (OSError,ValueError,TimeoutError):
            pass
    return {"status":"inconclusive"}

@request_deadline
def whois_query(server,name):
    # Fixed IANA bootstrap or its delegated registry. No proxy and no private destinations.
    if not re.fullmatch(r"[a-z0-9.-]{1,253}",server):
        raise ValueError("invalid WHOIS server")
    COUNTERS.add("dns")
    for item in socket.getaddrinfo(server,43,type=socket.SOCK_STREAM):
        addr=item[4][0]
        if not public_address(addr):
            continue
        sock=socket.socket(item[0],item[1],item[2])
        try:
            sock.settimeout(REQUEST_TIMEOUT)
            COUNTERS.add("tcp")
            sock.connect(item[4])
            COUNTERS.add("whois")
            sock.sendall((name+"\r\n").encode("ascii"))
            data=bytearray()
            while len(data)<=65536:
                chunk=sock.recv(4096)
                if not chunk:
                    return bytes(data).decode("utf-8","replace")
                data.extend(chunk)
        finally:
            sock.close()
    raise ValueError("no complete public WHOIS response")

@lru_cache(maxsize=256)
def whois_server(tld):
    try:
        rate_limit(tld,"whois.iana.org")
        text=whois_query("whois.iana.org",tld)
        match=re.search(r"^whois:\s*([a-z0-9.-]+)\s*$",text,re.I|re.M)
        return match[1].lower() if match else None
    except (OSError,ValueError,TimeoutError):
        return None

def whois(root):
    tld=root.rsplit(".",1)[1]
    try:
        server=whois_server(tld)
        if not server:
            return {"status":"inconclusive","reason":"no_iana_whois"}
        rate_limit(tld,server)
        reply=whois_query(server,root)
        if re.search(r"rate limit|too many|quota|try again|temporarily|access denied|blocked",reply,re.I):
            return {"status":"inconclusive","server":server}
        # Only explicit registry-specific negative forms. Never accept a bare
        # generic error or a registrar's WHOIS result as non-registration.
        negatives={
            "whois.verisign-grs.com": r'^No match for "'+re.escape(root)+r'"\.?$',
            "whois.nic.uk": r'^\s*No match for "'+re.escape(root)+r'"\.?\s*$',
            "whois.denic.de": r'^Status:\s*free\s*$',
            "whois.nic.fr": r'^%%\s*NOT FOUND\s*$',
        }
        if re.search(r"^Domain Name:\s*"+re.escape(root)+r"\s*$",reply,re.I|re.M):
            return {"status":"registered","server":server}
        if server in negatives and re.search(negatives[server],reply,re.I|re.M):
            return {"status":"absent","server":server}
        return {"status":"inconclusive","server":server}
    except (OSError,ValueError,TimeoutError):
        return {"status":"inconclusive"}

def check(host, *, root_for=registrable, dns_check=parent_dns, rdap_check=rdap,
          whois_check=whois, services_for=bootstrap, require_registry=False):
    try:
        root=root_for(host)
    except Exception as exc:
        return {"status":"inconclusive","reason":"registrable_lookup_error","error":type(exc).__name__}
    if not root or not valid_host(root) or compacted(root) or not (host==root or host.endswith("."+root)):
        return {"status":"inconclusive","reason":"no_safe_registrable_domain"}
    result={"registrable_domain":root,"status":"inconclusive"}
    try:
        result["dns"]=dns_check(root)
        if result["dns"].get("status")=="delegated":
            if not require_registry:
                result["status"]="registered"
                return result
            # A parking retirement requires fresh registry identity as well
            # as parent delegation. Never infer absence or expiry here.
            result["rdap"]=rdap_check(root,services_for())
            if result["rdap"].get("status")=="registered":
                result["status"]="registered"
            return result
        if result["dns"].get("status")!="absent":
            return result
        result["rdap"]=rdap_check(root,services_for())
        registry=result["rdap"]
        if registry.get("status")=="no_bootstrap":
            result["whois"]=whois_check(root)
            registry=result["whois"]
        if registry.get("status")=="registered":
            result["status"]="registered"
        elif registry.get("status")=="absent":
            result["status"]="unregistered"
    except Exception as exc:
        result["error"]=type(exc).__name__
    return result

def batch(hosts, *, budget=BATCH_BUDGET, domain_timeout=DOMAIN_TIMEOUT, require_registry=False):
    """One process, one bootstrap/PSL load, one result per original host."""
    hosts=list(dict.fromkeys(hosts))
    if len(hosts)>MAX_BATCH_HOSTS or not 0<budget<=BATCH_BUDGET or not 0<domain_timeout<=DOMAIN_TIMEOUT:
        raise ValueError("invalid registration batch limits")
    deadline=time.monotonic()+budget
    results={}
    deferred={"status":"inconclusive","reason":"batch_budget_exhausted"}
    if not hosts:
        return results
    try:
        with wall_limit(budget,RegistryDeadline()):
            try:
                psl=icann_psl()
            except Exception:
                return {h:{"status":"inconclusive","reason":"icann_psl_unavailable"} for h in hosts}
            try:
                services=bootstrap()
                bootstrap_error=None
            except Exception as exc:
                services=None
                bootstrap_error=exc
            def services_for():
                if bootstrap_error is not None:
                    raise bootstrap_error
                return services
            groups={}
            for host in hosts:
                root=registrable(host,psl=psl)
                if not root:
                    results[host]={"status":"inconclusive","reason":"no_safe_registrable_domain"}
                else:
                    groups.setdefault(root,[]).append(host)
            for root,group in groups.items():
                remaining=deadline-time.monotonic()
                # Do not start another root without its full reserved deadline.
                if remaining<domain_timeout:
                    break
                try:
                    with wall_limit(domain_timeout,RegistryDeadline()):
                        result=check(root,root_for=lambda _:root,dns_check=parent_dns,
                                     rdap_check=rdap,whois_check=whois,services_for=services_for,require_registry=require_registry)
                except RegistryDeadline:
                    result={"status":"inconclusive","registrable_domain":root,"reason":"registration_domain_deadline"}
                COUNTERS.add("cache_lookups",len(group))
                COUNTERS.add("cache_hits",len(group)-1)
                for host in group:
                    results[host]=result
    except RegistryDeadline:
        pass
    return {h:results.get(h,deferred) for h in hosts}

def main():
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("domain",nargs="?")
    p.add_argument("--batch",action="store_true",help="read newline-separated hosts from stdin or --input")
    p.add_argument("--input",type=Path)
    p.add_argument("--parking-scope",action="store_true",help="require independent RDAP identity even for delegated names")
    p.add_argument("--budget",type=float,default=BATCH_BUDGET)
    p.add_argument("--operation-metrics",action="store_true")
    a=p.parse_args()
    if a.batch:
        if a.domain:
            p.error("--batch uses stdin or --input")
        if a.input:
            with a.input.open(encoding="utf-8") as stream:
                raw=stream.read(16385)
        else:
            raw=sys.stdin.read(16385)
        if len(raw)>16384:
            p.error("registration batch input too large")
        hosts=[h.strip() for h in raw.splitlines() if h.strip()]
        print(json.dumps(batch(hosts,budget=a.budget,require_registry=a.parking_scope),indent=2,sort_keys=True))
    else:
        if not a.domain or a.input:
            p.error("a domain or --batch is required")
        try:
            with wall_limit(DOMAIN_TIMEOUT,RegistryDeadline()):
                result=check(a.domain,require_registry=a.parking_scope)
        except RegistryDeadline:
            result={"status":"inconclusive","reason":"registration_domain_deadline"}
        print(json.dumps(result,indent=2))
    if a.operation_metrics:
        for cache in (bootstrap,whois_server):
            info=cache.cache_info()
            COUNTERS.add("cache_hits",info.hits)
            COUNTERS.add("cache_lookups",info.hits+info.misses)
        print("OPERATION_COUNTS "+json.dumps(COUNTERS.snapshot(),sort_keys=True),file=sys.stderr)

if __name__=="__main__":
    main()
