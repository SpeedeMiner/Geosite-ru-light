#!/usr/bin/env python3
"""Read-only inventory and strict HTTPS parking evidence. Never edits routing rules."""
import argparse
import base64
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess

from locked_geosite_inputs import fields, parse_dat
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


def audit_native(mode, **fields):
    from discovery_cursor_artifact import native
    from parking_fingerprints import REGISTRY_PATH
    # Network requests must never pass through the matcher result cache.
    return json.loads(native("vpn-evidence", "parking-audit", REGISTRY_PATH, mode,
                             raw=json.dumps(fields, allow_nan=False).encode()))


def dns(host, *, retry_ipv4=False):
    result = audit_native("dns", host=host, retry=retry_ipv4)
    return result["ips"], result["evidence"]


def dns_parking_signals(ips, evidence, *, host=None):
    return audit_native("signals", ips=ips, evidence=evidence, host=ascii_host(host) if host else "")


def page_signals(body, headers, final_url, code):
    result = audit_native("page", body=base64.b64encode(body).decode("ascii"),
                          headers=headers, url=final_url, code=code)
    return result["status"], result["title"], result["markers"]


def diagnostic_dns_reuse(host, previous, current, *, now):
    result = audit_native("reuse", host=host, previous=previous, evidence=current, now=now.isoformat())
    return result["ips"], result["evidence"]


def probe(host, *, retry_ipv4=False, diagnostic_http=False, previous_https=None):
    return audit_native("probe", host=host, retry=retry_ipv4, diagnostic=diagnostic_http,
                        previous=previous_https)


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
