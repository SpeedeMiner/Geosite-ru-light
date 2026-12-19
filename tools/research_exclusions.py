"""Reuse reviewed Go policy lists; never infer exclusions from a substring or ASN."""
from functools import lru_cache
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
BANNED = ("habr.com", "4pda.to", "stream.kick.com")


GO_EXCLUSION_ARRAYS=(
    ("internal/ruunregistered/domains.go","domains"),
    ("internal/ruretired/icq.go","icqNames"),
    ("internal/ruretired/parked.go","parkedNames"),
    ("internal/ruretired/parked.go","unicodeAliases"),
)
MANDATORY_BANS={"habr.com","4pda.to","stream.kick.com"}

@lru_cache(maxsize=8)
def reviewed_exclusions(root=ROOT):
    result=set(MANDATORY_BANS)
    for filename,name in GO_EXCLUSION_ARRAYS:
        source=(root/filename).read_text(encoding="utf-8")
        blocks=re.findall(r"(?m)^var\s+"+re.escape(name)+r"\s*=\s*\[\.\.\.\]string\s*\{([^}]+)\}",source)
        if len(blocks)!=1:
            raise ValueError("missing or ambiguous Go exclusion array: "+name)
        rows=[]
        for raw in blocks[0].splitlines():
            line=raw.split("//",1)[0].strip()
            if not line:
                continue
            m=re.fullmatch(r'"([^"\\]+)",',line)
            if not m:
                raise ValueError("invalid Go exclusion entry: "+line)
            rows.append(m[1])
        if not rows or len(rows)!=len(set(rows)):
            raise ValueError("empty or duplicate Go exclusion array: "+name)
        result.update(rows)
    return frozenset(result)


@lru_cache(maxsize=8)
def canonical_exclusions(root=ROOT):
    names = set(reviewed_exclusions(root))
    registry = root / "data/retired-domains.json"
    if registry.is_file():
        from retired_domains import read
        # Match maintenance_exclusions: active retired names exclude subdomains.
        names.update(host for host, row in read(registry)["domains"].items()
                     if row["status"] == "retired")
    return frozenset(names | {x.encode("idna").decode("ascii") for x in names})


def excluded_target(host, names=None):
    names = canonical_exclusions() if names is None else names
    labels = host.lower().rstrip(".").split(".")
    return any(".".join(labels[i:]) in names for i in range(len(labels)))
