#!/usr/bin/env python3
"""Second-pass evidence for expiry candidates, never edits policy."""
import json
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_domain_parking import probe
from check_domain_registration import check, registrable, bootstrap, rdap, parent_dns

CANDIDATES = ("showmyip.biz", "showmyip.live", "showmyip.site", "t-atm.org",
              "whoer.live", "xn--b1aechhj6bof8g5a.site", "xn--d1abkf4ap.fun",
              "xn--90aifd0az.shop", "xn--h1ao.site")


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
                row[key] = probe(target, retry_ipv4=True, diagnostic_http=True)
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
        except Exception as exc:
            row["registration_error"] = type(exc).__name__
        print(json.dumps(row, ensure_ascii=False), flush=True)
    Path("parking-followup.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2))
    # The two newly discovered IDNs need an independent confirmation, not just
    # the shared IP or an inconclusive HTTPS result from the first pass.
    for row in rows:
        if row["host"] not in ("xn--90aifd0az.shop", "xn--h1ao.site"):
            continue
        ns = row["dns"].get(row["host"] + " NS", {}).get("answer", "").lower()
        if not all(name in ns for name in ("ns1.expired.reg.ru.", "ns2.expired.reg.ru.")):
            raise RuntimeError("new expiry delegation not reproduced: " + row["host"])
        if row.get("independent_rdap", {}).get("status") != "registered":
            raise RuntimeError("registry confirmation not established: " + row["host"])
        if row["https"]["status"] == "RESPONDED" or row["www_https"]["status"] == "RESPONDED":
            raise RuntimeError("live web response under proposed expiry exclusion: " + row["host"])


if __name__ == "__main__":
    main()
