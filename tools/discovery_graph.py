"""Deterministic, bounded discovery provenance. No routing authorization."""
import json
from pathlib import Path
import os
import tempfile

def matches_suffix(name, suffix):
    return name == suffix or name.endswith("." + suffix)

def load_denylist(path=None):
    path = path or Path(__file__).resolve().parents[1] / "data/shared-infra-denylist.txt"
    return frozenset(line.strip().lower() for line in path.read_text().splitlines()
                     if line.strip() and not line.lstrip().startswith("#"))

def rotate_inventory(inventory, quota, cursor=""):
    """Lexicographic circular keyset cursor, resilient to insertion/deletion."""
    from discovery_cursor_artifact import native
    names, cursor = json.loads(native("discovery-graph", "rotate", raw=json.dumps(dict(
        names=list(inventory), quota=quota, cursor=cursor)).encode()))
    return names, cursor


def atomic_text(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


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
    """Compatibility facade; native replay owns graph admission and output.

    Network producers submit whole ordered phases, not one process per edge.
    Replaying observations avoids trusting or restoring mutable graph state.
    """
    def __init__(self, seeds, denylist=None, *, go_binary=None):
        self.denylist = load_denylist() if denylist is None else frozenset(denylist)
        self.seeds = list(seeds)
        self.go_binary = go_binary
        self.operations = []
        self._artifact = None

    def apply(self, operations):
        from discovery_cursor_artifact import native
        operations = list(operations)
        offset = len(self.operations)
        combined = self.operations + operations
        result = json.loads(native("discovery-graph", raw=json.dumps(dict(
            seeds=self.seeds, denylist=sorted(self.denylist), operations=combined)).encode(),
            go_binary=self.go_binary))
        self.operations = combined
        self._artifact = result["graph"]
        return result["accepted"][offset:]

    def inventory(self, host):
        self.operations.append(dict(op="inventory", target=host))
        self._artifact = None

    def infrastructure(self, host, ips, asns):
        self.operations.append(dict(op="infrastructure", target=host, ips=ips, asns=asns))
        self._artifact = None

    def shared(self, host):
        return any(matches_suffix(host, suffix) for suffix in self.denylist)

    def observe_many(self, observations):
        return self.apply(dict(op="observe", source=source, target=target, kind=kind,
                               certificate_roots=roots)
                          for source, target, kind, roots in observations)

    def observe(self, source, target, kind, *, certificate_roots=0):
        return self.observe_many([(source, target, kind, certificate_roots)])[0]

    @property
    def depth(self):
        return self.artifact()["depth"]

    @property
    def nodes(self):
        return self.artifact()["nodes"]

    @property
    def edges(self):
        return self.artifact()["edges"]

    def artifact(self):
        if self._artifact is None:
            self.apply([])
        return self._artifact
