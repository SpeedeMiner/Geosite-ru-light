"""Bounded DNS and official-document provenance; never routing proof."""
import subprocess

from pipeline_telemetry import COUNTERS

KINDS = ("CNAME", "HTTPS", "SVCB")
MAX_DOCUMENT = 65536
def parse_dns_answers(text, owner, kind, normalize):
    """Accept only exact-owner records; ignore additional/implicit aliases."""
    out = set()
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[2:4] != ["IN", kind]:
            continue
        if normalize(fields[0]) != owner:
            continue
        if kind == "CNAME":
            raw = fields[4]
        elif kind in ("HTTPS", "SVCB") and len(fields) >= 6 and fields[4].isdigit():
            raw = fields[5]
        else:
            continue
        target = normalize(raw)
        if target and target != owner:
            out.add(target)
    return sorted(out)[:32]

def dns_dependencies(seed, normalize):
    found = set()
    warnings = []
    for kind in KINDS:
        COUNTERS.add("dns")
        try:
            result = subprocess.run(
                ["dig", "+noall", "+answer", "+time=1", "+tries=1",
                 seed + ".", kind], capture_output=True, timeout=2,
                check=True, text=True)
            if len(result.stdout) > MAX_DOCUMENT:
                raise ValueError("DNS response too large")
            found.update((target, "DNS_" + kind)
                         for target in parse_dns_answers(result.stdout, seed, kind, normalize))
        except (OSError, subprocess.SubprocessError, ValueError):
            warnings.append("DNS_" + kind + " unavailable")
    return sorted(found), warnings

