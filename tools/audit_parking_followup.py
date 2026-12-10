#!/usr/bin/env python3
"""Second-pass evidence for expiry candidates, never edits policy."""
import json
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_domain_parking import probe, dns as probe_dns, EXPIRY_CANDIDATES
from parking_fingerprints import entries
from check_domain_registration import check, registrable, bootstrap, rdap, public_address

CANDIDATES = tuple(EXPIRY_CANDIDATES)


def examine(host):
    row = {"host": host, "https": probe(host, retry_ipv4=True),
           "www_https": probe("www." + host, retry_ipv4=True)}
    # Only reviewed expiry candidates reach this function.
    # HTTP is additional unauthenticated evidence, never a registry decision.
    signals = row["https"].get("dns_parking_signals", []) + row["www_https"].get("dns_parking_signals", [])
    if any(m["id"] == "registrar_parking_dns" for m in signals):
        for key, target, secure in (("http_diagnostic", host, "https"),
                                    ("www_http_diagnostic", "www." + host, "www_https")):
            if row[secure]["status"] not in ("EXPIRED_SIGNAL", "RESPONDED"):
                row[key] = probe(target, retry_ipv4=True, diagnostic_http=True, previous_https=row[secure])
    dns = {}
    for target in (host, "www." + host, "mail." + host):
        for kind in ("A", "AAAA", "CNAME", "MX", "NS", "SOA"):
            try:
                p = subprocess.run(["dig", "+time=3", "+tries=2", "+noall", "+comments",
                                    "+answer", "+authority", target, kind],
                                   capture_output=True, text=True, timeout=9)
                dns[target + " " + kind] = {"exit": p.returncode, "answer": p.stdout}
            except subprocess.TimeoutExpired:
                dns[target + " " + kind] = {"error": "timeout"}
    row["dns"] = dns
    ns=dns.get(host+" NS",{})
    if (ns.get("exit")!=0 or "status: SERVFAIL" in ns.get("answer","") or
            "status: REFUSED" in ns.get("answer","")):
        _,attempts=probe_dns(host,retry_ipv4=True)
        row["ns_retry"]=[a for a in attempts if a["type"]=="NS"]
    return row


def independent_registry(root, *, query=rdap, services=bootstrap, sleep=time.sleep):
    """Retry transient registry failures; never accept an unconfirmed result."""
    attempts = []
    for delay in (0, 2, 5):
        if delay:
            sleep(delay)
        try:
            result = query(root, services())
        except (OSError, ValueError, TimeoutError) as exc:
            result = {"status": "inconclusive", "error": type(exc).__name__}
        attempts.append(result)
        if result.get("status") in ("registered", "absent", "no_bootstrap"):
            break
    return attempts[-1], attempts


EXPIRED_NS = {
    label+"."+item["value"]+"." for item in entries("dns_ns","strong")
    if item["value"]=="expired.reg.ru" for label in ("ns1","ns2")}
if len(EXPIRED_NS)!=2:
    raise ValueError("missing reviewed expiry nameservers")
REVIEWED_IDNS = {"xn--90aifd0az.shop", "xn--h1ao.site"}


def parent_expiry_delegation(root):
    """Positive referral evidence from two distinct TLD nameservers/IPs.

    Not RDAP, not proof of expiry date or non-registration. Only for the two
    already-reviewed parking candidates. Never used by the retirement engine.
    """
    import dns.flags
    import dns.message
    import dns.name
    import dns.query
    import dns.rcode
    import dns.rdatatype
    import dns.resolver
    if root not in REVIEWED_IDNS:
        raise ValueError("not a reviewed expiry candidate")
    resolver = dns.resolver.Resolver()
    resolver.timeout, resolver.lifetime = 2, 4
    parent = root.split(".", 1)[1]
    target = dns.name.from_text(root)
    evidence, ips = [], set()
    matches = 0
    try:
        servers = sorted({str(rr.target).lower() for rr in resolver.resolve(parent, "NS", search=False)})
    except Exception as exc:
        return {"status": "inconclusive", "error": type(exc).__name__, "answers": evidence}
    for server in servers[:6]:
        try:
            address = next(str(rr) for rr in resolver.resolve(server, "A", search=False)
                           if public_address(str(rr)) and str(rr) not in ips)
            ips.add(address)
            request = dns.message.make_query(target, "NS")
            request.flags &= ~dns.flags.RD
            reply = dns.query.udp(request, address, timeout=3)
            if reply.flags & dns.flags.TC:
                reply = dns.query.tcp(request, address, timeout=3)
            code = reply.rcode()
            referral = {str(rr.target).lower()
                        for rrset in reply.authority
                        if rrset.name == target and rrset.rdtype == dns.rdatatype.NS
                        for rr in rrset}
            evidence.append({"server": server, "ip": address, "rcode": dns.rcode.to_text(code),
                             "referral": sorted(referral), "answer_count": len(reply.answer)})
            if (code == dns.rcode.NOERROR and not reply.answer and referral == EXPIRED_NS
                    and not (reply.flags & dns.flags.AA)):
                matches += 1
            elif code == dns.rcode.NXDOMAIN or (code == dns.rcode.NOERROR and referral):
                return {"status": "conflict", "answers": evidence}
        except Exception as exc:
            evidence.append({"server": server, "error": type(exc).__name__})
    return {"status": "expired_delegation" if matches >= 2 else "inconclusive",
            "matches": matches, "answers": evidence}


def expiry_review(row):
    """Require independent evidence; never turn transport failure into removal."""
    if row["https"]["status"] == "RESPONDED" or row["www_https"]["status"] == "RESPONDED":
        return "live_response"
    if any(row.get(key, {}).get("status") == "RESPONDED"
           for key in ("http_diagnostic", "www_http_diagnostic")):
        return "live_response"
    # Require exact-owner NS records in a successful response; never
    # match arbitrary output substrings or a parent's delegation.
    host=row["host"]
    ns=row["dns"].get(host+" NS",{})
    attempts=[dict(output=ns.get("answer",""),exit=ns.get("exit"))]+row.get("ns_retry",[])
    referrals=[]
    for answer in attempts:
        if answer.get("exit")!=0 or "status: NOERROR" not in answer.get("output",""):
            continue
        records={cells[4].lower() for line in answer["output"].splitlines()
                 if len(cells:=line.split())==5 and cells[0].lower().rstrip(".")==host
                 and cells[2:4]==["IN","NS"]}
        if records:
            referrals.append(records)
    if not referrals or any(records!=EXPIRED_NS for records in referrals):
        return "delegation_unconfirmed"
    status = row.get("independent_rdap", {}).get("status")
    # A registered RDAP object is not itself an expiry signal.
    notices = all(row.get(secure, {}).get("status") == "EXPIRED_SIGNAL"
                  or row.get(plain, {}).get("status") == "EXPIRED_SIGNAL"
                  for secure, plain in (("https", "http_diagnostic"),
                                        ("www_https", "www_http_diagnostic")))
    if status == "registered" and notices:
        return "rdap_confirmed"
    # Only an inconclusive RDAP response permits this distinct evidence path.
    # Both names must yield the actual expiry notice, not only an HTTP failure.
    if (row["host"] in REVIEWED_IDNS and status == "inconclusive"
            and row.get("parent_expiry_delegation", {}).get("status") == "expired_delegation"
            and row["parent_expiry_delegation"].get("matches", 0) >= 2
            and all(row.get(secure, {}).get("status") == "EXPIRED_SIGNAL"
                    or row.get(plain, {}).get("status") == "EXPIRED_SIGNAL"
                    for secure, plain in (("https", "http_diagnostic"),
                                          ("www_https", "www_http_diagnostic")))):
        return "authoritative_delegation_and_notice"
    return "registry_unconfirmed"


def main():
    # Registry functions use signal deadlines, so run them in the main thread.
    with ThreadPoolExecutor(max_workers=7) as pool:
        rows = list(pool.map(examine, CANDIDATES))
    for row in rows:
        host = row["host"]
        try:
            root = registrable(host)
            row["registration"] = check(host)
            if root:
                row["independent_rdap"], row["independent_rdap_attempts"] = independent_registry(root)
                if host in REVIEWED_IDNS and row["independent_rdap"]["status"] == "inconclusive":
                    row["parent_expiry_delegation"] = parent_expiry_delegation(root)
        except Exception as exc:
            row["registration_error"] = type(exc).__name__
        if host in REVIEWED_IDNS:
            row["expiry_review"] = expiry_review(row)
        print(json.dumps(row, ensure_ascii=False), flush=True)
    Path("parking-followup.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2))
    # Only explicitly reviewed exclusions. No changes to automatic retirement.
    for row in rows:
        if row["host"] in REVIEWED_IDNS and row["expiry_review"] not in (
                "rdap_confirmed", "authoritative_delegation_and_notice"):
            raise RuntimeError("expiry confirmation not established: " + row["host"] + ": " + row["expiry_review"])


if __name__ == "__main__":
    main()
