#!/usr/bin/env python3
"""Fail-closed registry-level checks. No exclusion from recursive NXDOMAIN alone."""
from functools import wraps
import signal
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

def request_deadline(func):
    # Registry CLI runs in a dedicated Linux subprocess, on its main thread.
    # Socket inactivity timeouts alone do not bound slow trickle responses or
    # blocking getaddrinfo. SIGALRM covers the entire request including DNS.
    @wraps(func)
    def bounded(*args,**kwargs):
        def expired(signum,frame):
            raise TimeoutError("registry request deadline")
        previous=signal.signal(signal.SIGALRM,expired)
        signal.setitimer(signal.ITIMER_REAL,REQUEST_TIMEOUT)
        try:
            return func(*args,**kwargs)
        finally:
            signal.setitimer(signal.ITIMER_REAL,0)
            signal.signal(signal.SIGALRM,previous)
    return bounded

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def public_address(value):
    addr=ip_address(value)
    return addr.is_global and not addr.is_multicast and not addr.is_reserved

@request_deadline
def read_https(url, limit=1048576):
    u=urlsplit(url)
    if u.scheme!="https" or not u.hostname or u.username or u.password or u.port not in (None,443):
        raise ValueError("invalid registry URL")
    # Fixed IANA bootstrap origin or a registry URL supplied by IANA.
    opener=build_opener(ProxyHandler({}),NoRedirect())
    req=Request(url,headers={"Accept":"application/rdap+json, application/json","User-Agent":"Geosite-registration-audit/1"})
    try:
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

def registrable(host):
    if not valid_host(host) or compacted(host):
        return None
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
    answer=resolver.resolve(parent,"NS",search=False)
    ns_names=sorted({str(r.target).rstrip(".") for r in answer})
    absent=[]; addresses=set(); evidence=[]
    # At most six independent nameserver names, one address per server.
    for server in ns_names[:6]:
        try:
            ips=resolver.resolve(server,"A",search=False)
            addr=next(str(x) for x in ips if public_address(str(x)) and str(x) not in addresses)
            addresses.add(addr)
            query=dns.message.make_query(root,"NS")
            query.flags &= ~dns.flags.RD
            reply=dns.query.udp(query,addr,timeout=3)
            if reply.flags & dns.flags.TC:
                reply=dns.query.tcp(query,addr,timeout=3)
            aa=bool(reply.flags & dns.flags.AA)
            soa=any(rr.rdtype==dns.rdatatype.SOA and rr.name==dns.name.from_text(parent) for rr in reply.authority)
            code=dns.rcode.to_text(reply.rcode())
            evidence.append({"ns":server,"ip":addr,"rcode":code,"aa":aa,"parent_soa":soa})
            if aa and reply.rcode()==dns.rcode.NXDOMAIN and soa and not reply.answer:
                absent.append(server)
            elif reply.rcode()==dns.rcode.NOERROR or (aa and reply.rcode()==dns.rcode.NXDOMAIN and not soa):
                return {"status":"inconclusive","answers":evidence}
        except Exception as exc:
            evidence.append({"ns":server,"error":type(exc).__name__})
        if len(absent)>=2:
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
    for item in socket.getaddrinfo(server,43,type=socket.SOCK_STREAM):
        addr=item[4][0]
        if not public_address(addr):
            continue
        sock=socket.socket(item[0],item[1],item[2])
        try:
            sock.settimeout(REQUEST_TIMEOUT)
            sock.connect(item[4])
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

def whois(root):
    tld=root.rsplit(".",1)[1]
    try:
        text=whois_query("whois.iana.org",tld)
        match=re.search(r"^whois:\s*([a-z0-9.-]+)\s*$",text,re.I|re.M)
        if not match:
            return {"status":"inconclusive","reason":"no_iana_whois"}
        server=match[1].lower()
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
          whois_check=whois, services_for=bootstrap):
    root=root_for(host)
    if not root or not valid_host(root) or compacted(root) or not (host==root or host.endswith("."+root)):
        return {"status":"inconclusive","reason":"no_safe_registrable_domain"}
    result={"registrable_domain":root,"status":"inconclusive"}
    try:
        result["dns"]=dns_check(root)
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

if __name__=="__main__":
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("domain")
    a=p.parse_args()
    print(json.dumps(check(a.domain),indent=2))
