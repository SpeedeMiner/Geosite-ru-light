#!/usr/bin/env python3
"""Second-pass evidence for expiry candidates, never edits policy."""
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_domain_parking import probe
from check_domain_registration import check, registrable, bootstrap, rdap, parent_dns

CANDIDATES = ("showmyip.biz", "showmyip.live", "showmyip.site", "t-atm.org",
              "whoer.live", "xn--b1aechhj6bof8g5a.site", "xn--d1abkf4ap.fun")


def examine(host):
    row = {"host": host, "https": probe(host), "www_https": probe("www." + host)}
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
                row["independent_rdap"] = rdap(root, bootstrap())
        except Exception as exc:
            row["registration_error"] = type(exc).__name__
        print(json.dumps(row, ensure_ascii=False), flush=True)
    Path("parking-followup.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
