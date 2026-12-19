"""Compatibility API for native corporate CORE proof and bulk matching."""
import ipaddress
import json
from discovery_cursor_artifact import native


def read_policy(path, *, go_binary=None):
    data = json.loads(native("corporate-core", "policy", path, go_binary=go_binary))
    return {int(asn): tuple(value) for asn, value in data.items()}


def read_core_prefixes(path, policy, *, go_binary=None):
    rows = json.loads(native("corporate-core", "prefixes", path,
                             raw=json.dumps(policy).encode(), go_binary=go_binary))
    return [(ipaddress.ip_network(row["network"]), set(row["origins"])) for row in rows]


def core_matches_many(queries, prefixes, policy):
    if not queries:
        return {}
    request = dict(policy=policy, prefixes=[dict(network=str(net), origins=sorted(asns))
                                            for net, asns in prefixes], queries=queries)
    result = json.loads(native("corporate-core", "match", raw=json.dumps(request).encode()))
    return {name: (row["asns"], row["groups"]) for name, row in result.items()}


def core_matches(ips, prefixes, policy):
    return core_matches_many({"query": ips}, prefixes, policy)["query"]


def core_inventory(folder, *, go_binary=None):
    if not folder or not (folder / "geosite_RU_geoip_upstream.json").is_file():
        return None
    data = json.loads(native("corporate-core", "receipt", folder, go_binary=go_binary))
    return (data["proof"], {int(asn): tuple(value) for asn, value in data["policy"].items()},
            [(ipaddress.ip_network(row["network"]), set(row["origins"])) for row in data["prefixes"]])


def core_snapshot(folder, *, go_binary=None):
    inventory = core_inventory(folder, go_binary=go_binary)
    return inventory[0] if inventory is not None else None
