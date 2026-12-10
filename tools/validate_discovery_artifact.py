"""Read-only validation of actual discovery output, not routing authorization."""
import csv
import json
from pathlib import Path
from discovery_graph import MAX_DEPTH, TECHNICAL, DOCUMENT, load_denylist, matches_suffix
from weekly_vpn_plan import compacted, valid_host
from research_exclusions import excluded_target

HOST_TYPES = {"Domain", "Subdomain/API"}

def require(value, message):
    if not value:
        raise ValueError(message)

def validate(graph, rows, seeds, denylist, state):
    require(graph.get("schema_version") == 1 and graph.get("mode") == "PROVENANCE_ONLY"
            and graph.get("max_depth") == MAX_DEPTH, "invalid graph schema")
    nodes = graph["nodes"]
    by_id = {node["id"]: node for node in nodes}
    require(len(by_id) == len(nodes) and list(by_id) == sorted(by_id), "duplicate or unordered nodes")
    require(all(node["id"] == node["type"] + ":" + node["value"] for node in nodes),
            "inconsistent node identity")
    depth = graph["depth"]
    require(set(seeds) <= set(depth) and all(depth[seed] == 0 for seed in seeds),
            "curated roots missing")
    require(all(type(n) is int and 0 <= n <= MAX_DEPTH
                and (n != 0 or name in seeds) and (not compacted(name) or name in seeds)
                for name, n in depth.items()), "invalid graph depth")
    host_nodes = {node["value"] for node in nodes if node["type"] in HOST_TYPES}
    require(set(depth) <= host_nodes, "depth without host node")
    require(all(valid_host(name) and (not compacted(name) or name in seeds)
                and not excluded_target(name) for name in host_nodes), "prohibited host node")
    def shared(name):
        return any(matches_suffix(name, suffix) for suffix in denylist)
    triples = [(edge["source"], edge["target"], edge["type"]) for edge in graph["edges"]]
    require(triples == sorted(set(triples)), "duplicate or unordered edges")
    incoming = {}
    dns_sources = {}
    for source, target, kind in triples:
        require(source in by_id and target in by_id, "dangling graph edge")
        src, dst = by_id[source], by_id[target]
        if kind.startswith("DNS_"):
            require(src["type"] in HOST_TYPES and dst["type"] == "DNS Dependency"
                    and src["value"] in depth and depth[src["value"]] < MAX_DEPTH
                    and not shared(src["value"]), "invalid DNS traversal")
            require(target not in dns_sources, "ambiguous DNS dependency")
            dns_sources[target] = src["value"]
        elif kind in {"TLS_SAN", "CT_SAN"} | DOCUMENT:
            require(src["type"] in HOST_TYPES and dst["type"] in HOST_TYPES
                    and src["value"] in depth and depth[src["value"]] < MAX_DEPTH
                    and not shared(src["value"]) and not compacted(dst["value"]),
                    "invalid domain traversal")
            incoming.setdefault(dst["value"], []).append(src["value"])
        elif kind in {"SHARED_IP", "ASN", "SHARED_INFRA"}:
            require(src["type"] in HOST_TYPES and dst["type"] == "Infrastructure",
                    "invalid terminal infrastructure")
        elif kind == "OPERATES":
            require(src["type"] == "Organization" and dst["type"] == "Service",
                    "invalid organization edge")
        elif kind == "CURATED_SEED":
            require(src["type"] == "Service" and dst["value"] in seeds,
                    "uncurated root")
        elif kind != "TARGET":
            raise ValueError("unknown graph edge")
    for source, target, kind in triples:
        if kind == "TARGET":
            require(source in dns_sources and by_id[target]["type"] in HOST_TYPES
                    and not compacted(by_id[target]["value"]), "invalid DNS target")
            incoming.setdefault(by_id[target]["value"], []).append(dns_sources[source])
    for host, hops in depth.items():
        if hops:
            require(not shared(host) and any(depth.get(src, MAX_DEPTH) + 1 == hops
                        for src in incoming.get(host, ())), "unreachable discovery host")
    for host in incoming:
        require(host in depth or shared(host), "unclassified terminal host")
    seen = set()
    for row in rows:
        host = row["domain"]
        require(host in host_nodes and host not in seen and not compacted(host)
                and not shared(host) and not excluded_target(host), "invalid research row")
        seen.add(host)
    require(state.get("schema_version") == 1, "invalid cursor schema")
    require(set(state.get("ct_cursors", {})) <= set(seeds), "uncurated CT cursor")
    return {"nodes": len(nodes), "edges": len(triples), "rows": len(seen),
            "max_observed_depth": max(depth.values(), default=0),
            "ct_cursors": len(state.get("ct_cursors", {})),
            "authorization": False}

def main():
    from discover_corporate_domains import load_seeds
    graph = json.loads(Path("geosite_RU_discovery_graph.json").read_text())
    state = json.loads(Path("geosite_RU_discovery_state.json").read_text())
    seeds = {host for _, host in load_seeds(Path("data/corporate_discovery_seeds.tsv"))}
    with Path("geosite_RU_discovery_raw.tsv").open(newline="") as stream:
        result = validate(graph, list(csv.DictReader(stream, delimiter="\t")), seeds,
                          load_denylist(), state)
    print("DISCOVERY_GRAPH_ACCEPTANCE " + json.dumps(result, sort_keys=True))

if __name__ == "__main__":
    main()
