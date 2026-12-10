"""Deterministic, bounded discovery provenance. No routing authorization."""
from bisect import bisect_right
import json
from pathlib import Path
import os
import tempfile

from weekly_vpn_plan import compacted, valid_host
from corporate_ct import _psl
from research_exclusions import excluded_target

MAX_DEPTH = 2
TECHNICAL = frozenset({"TLS_SAN", "CT_SAN", "DNS_CNAME", "DNS_HTTPS",
                       "DNS_SVCB", "SHARED_IP", "ASN"})
DOCUMENT = frozenset({"HTTPS_REDIRECT", "HTML_CANONICAL", "ASSETLINKS",
                      "MANIFEST", "HTML_PRECONNECT", "CSP", "CSP_REPORT_ONLY"})

def matches_suffix(name, suffix):
    return name == suffix or name.endswith("." + suffix)

def load_denylist(path=None):
    path = path or Path(__file__).resolve().parents[1] / "data/shared-infra-denylist.txt"
    return frozenset(line.strip().lower() for line in path.read_text().splitlines()
                     if line.strip() and not line.lstrip().startswith("#"))

def rotate_inventory(inventory, quota, cursor=""):
    """Lexicographic circular keyset cursor, resilient to insertion/deletion."""
    names = sorted(set(inventory))
    if not names or quota <= 0:
        return [], cursor
    start = bisect_right(names, cursor) % len(names)
    selected = (names[start:] + names[:start])[:min(quota, len(names))]
    return selected, selected[-1]

def atomic_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            stream.write("\n")
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

class DiscoveryGraph:
    """Directed, typed observation graph. Organization/service metadata is
    descriptive; only domain observations count toward the two-hop limit."""
    def __init__(self, seeds, denylist=None):
        self.denylist = load_denylist() if denylist is None else frozenset(denylist)
        self.seeds = {host for _, host in seeds}
        self.nodes = {}
        self.edges = set()
        self.depth = {host: 0 for host in self.seeds}
        for group, host in sorted(set(seeds)):
            org = self._node("Organization", group)
            service = self._node("Service", group + ":" + host)
            domain = self._host_node(host)
            self.edges.update({(org, service, "OPERATES"), (service, domain, "CURATED_SEED")})

    def _node(self, kind, value):
        key = kind + ":" + value
        self.nodes[key] = {"id": key, "type": kind, "value": value}
        return key

    def _host_node(self, host):
        lib, ctx = _psl()
        root = lib.psl_registrable_domain(ctx, host.encode("ascii"))
        kind = "Subdomain/API" if root and root != host.encode("ascii") else "Domain"
        return self._node(kind, host)

    def inventory(self, host):
        """Record DNS-only inventory without making it a traversal root."""
        if not valid_host(host) or compacted(host) or excluded_target(host) or self.shared(host):
            return
        self._host_node(host)

    def infrastructure(self, host, ips, asns):
        # Address and ASN edges are terminal attributes, never reverse lookups.
        if self.shared(host) or not any(kind + ':' + host in self.nodes for kind in ('Domain', 'Subdomain/API')):
            return
        node = self._host_node(host)
        for value, kind in [(ip, "SHARED_IP") for ip in ips] + [(asn, "ASN") for asn in asns]:
            dest = self._node("Infrastructure", kind + ":" + value)
            self.edges.add((node, dest, kind))

    def shared(self, host):
        return any(matches_suffix(host, suffix) for suffix in self.denylist)

    def observe(self, source, target, kind, *, certificate_roots=0):
        """Return whether a new domain is admissible for research, not DIRECT.
        Shared destinations are recorded as terminal infrastructure only."""
        if kind not in TECHNICAL | DOCUMENT:
            raise ValueError("unknown discovery edge")
        if (source not in self.depth or self.depth[source] >= MAX_DEPTH
                or self.shared(source) or source == target or not valid_host(target) or excluded_target(target)
                or compacted(target) or certificate_roots > 50):
            return False
        # A compact source is allowed only when explicitly curated.
        if compacted(source) and source not in self.seeds:
            return False
        if kind in {"SHARED_IP", "ASN"}:
            # Infrastructure attributes are not hostname traversal pivots.
            return False
        source_id = self._host_node(source)
        target_id = self._host_node(target)
        shared = self.shared(target)
        if kind.startswith("DNS_"):
            dep = self._node("DNS Dependency", source + ":" + kind + ":" + target)
            self.edges.add((source_id, dep, kind))
            self.edges.add((dep, target_id, "TARGET"))
        else:
            self.edges.add((source_id, target_id, kind))
        if shared:
            infra = self._node("Infrastructure", target)
            self.edges.add((target_id, infra, "SHARED_INFRA"))
            return False
        self.depth[target] = min(self.depth.get(target, MAX_DEPTH), self.depth[source] + 1)
        return target not in self.seeds

    def artifact(self):
        return {"schema_version": 1, "mode": "PROVENANCE_ONLY",
                "max_depth": MAX_DEPTH, "depth": dict(sorted(self.depth.items())),
                "nodes": [self.nodes[k] for k in sorted(self.nodes)],
                "edges": [{"source": a, "target": b, "type": t}
                          for a, b, t in sorted(self.edges)]}
