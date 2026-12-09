"""Reuse reviewed Go policy lists; never infer exclusions from a substring or ASN."""
from functools import lru_cache
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
BANNED = ("habr.com", "4pda.to", "stream.kick.com")


def _array(path, name):
    text = path.read_text(encoding="utf-8")
    match = re.search(r"var " + name + r" = \[\.\.\.\]string\{(.*?)\}", text, re.S)
    if not match:
        raise ValueError(f"missing reviewed domain array: {path}:{name}")
    values = re.findall(r'^\s*"([^"]+)",\s*$', match[1], re.M)
    if not values:
        raise ValueError(f"empty reviewed domain array: {path}:{name}")
    return values


@lru_cache(maxsize=8)
def reviewed_exclusions(root=ROOT):
    root = Path(root)
    names = set(BANNED)
    for rel, name in (
        ("internal/ruretired/icq.go", "icqNames"),
        ("internal/ruretired/parked.go", "parkedNames"),
        ("internal/ruretired/parked.go", "unicodeAliases"),
        ("internal/ruunregistered/domains.go", "domains"),
    ):
        names.update(x.encode("idna").decode("ascii") for x in _array(root / rel, name))
    return frozenset(names)


def excluded_target(host, names=None):
    names = reviewed_exclusions() if names is None else names
    labels = host.lower().rstrip(".").split(".")
    return any(".".join(labels[i:]) in names for i in range(len(labels)))
