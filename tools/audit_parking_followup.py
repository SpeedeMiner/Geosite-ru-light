#!/usr/bin/env python3
"""Second-pass evidence for expiry candidates, never edits policy."""
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_domain_parking import audit_native, EXPIRY_CANDIDATES
from check_domain_registration import review, registry_transport

CANDIDATES = tuple(EXPIRY_CANDIDATES)


def examine(host):
    return audit_native("examine", host=host)


REVIEWED_IDNS = {"xn--90aifd0az.shop", "xn--h1ao.site"}


def parent_expiry_delegation(root):
    """Positive referral evidence from two distinct TLD nameservers/IPs.

    Not RDAP, not proof of expiry date or non-registration. Only for the two
    already-reviewed parking candidates. Never used by the retirement engine.
    """
    if root not in REVIEWED_IDNS:
        raise ValueError("not a reviewed expiry candidate")
    return registry_transport("expiry", root)


def expiry_review(row):
    """Read-only proof; the native verifier does not authorize removal."""
    return audit_native("expiry-review", row=row)


def main():
    with ThreadPoolExecutor(max_workers=7) as pool:
        rows = list(pool.map(examine, CANDIDATES))
    try:
        registry = review(CANDIDATES)
    except Exception:
        registry = {}
    for row in rows:
        host = row["host"]
        try:
            evidence = registry[host]
            if "registration" not in evidence:
                row["registration"] = evidence
            else:
                row.update(evidence)
                if host in REVIEWED_IDNS and row["independent_rdap"]["status"] == "inconclusive":
                    row["parent_expiry_delegation"] = parent_expiry_delegation(row["registration"]["registrable_domain"])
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
