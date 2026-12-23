"""Minimal compatibility shim for remaining Wave 2-6 Python modules until Wave 6.

All production workflows and Go tools invoke geosite-delta directly.
"""
from dataclasses import dataclass
from functools import lru_cache
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from threading import Lock

LOCK = Path("data/geosite-inputs.lock.json")
REPORT = Path("geosite_RU_inputs.json")
REGISTRY = Path("data/geosite-recovery-releases.json")
MAX_SIZE = 128 * 1024 * 1024

CATEGORIES = set(
    "RU BLOCK APPLE EPICGAMES ESCAPEFROMTARKOV FACEIT GITHUB GOOGLE-DEEPMIND "
    "GOOGLE-PLAY MICROSOFT PINTEREST RIOT STEAM TELEGRAM TWITCH TWITCH-ADS "
    "WIN-SPY YOUTUBE".split()
)
HOST = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*")
NAME = re.compile(
    r"geosite_(?:[A-Z0-9]+(?:-[A-Z0-9]+)*\.(?:dat|srs|mrs)|RU\.dat\.sha256sum|"
    r"RU_categories\.txt|RU_hydra_appended_categories\.txt|RU_new_sources\.txt|"
    r"srs\.sha256sum|mrs\.sha256sum)"
)
CDN = re.compile(
    r"geosite_(?:[A-Z0-9]+(?:-[A-Z0-9]+)*\.(?:dat|srs|mrs)|mrs\.sha256sum)"
)


@dataclass(frozen=True)
class Source:
    name: str
    url: str
    output: Path
    tier: int


class SnapshotMissing(FileNotFoundError):
    """Only the absent store or absent exact-lock manifest is a cache miss."""


class SnapshotIntegrityError(ValueError):
    """Bind a validation failure to its reviewed source, not the entire tree."""
    def __init__(self, row, reason, message):
        self.row = row
        self.reason = reason
        super().__init__(message)


_DIAGNOSTIC_LOCK = Lock()


def diagnostic(row, method, reason, *, mode):
    record = dict(schema=1, mode=mode, source=row["name"],
                  revision=row.get("revision"), expected_digest=row.get("sha256"),
                  fetch_method=method, failure_reason=reason)
    line = json.dumps(record, sort_keys=True)
    with _DIAGNOSTIC_LOCK:
        print("GEOSITE_INPUT_DIAGNOSTIC " + line, flush=True)
        if path := os.getenv("GEOSITE_INPUT_DIAGNOSTICS"):
            with Path(path).open("a") as stream:
                stream.write(line + "\n")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def v2fly_row(lock):
    row = lock["domain_list_community"]
    return dict(name="v2fly", revision=row["revision"],
                sha256=row.get("archive_tree_sha256"), repository=row["repository"])


def check_snapshot(row, condition, reason, message):
    if not condition:
        raise SnapshotIntegrityError(row, reason, message)


def locked_cli():
    if "GEOSITE_INPUT_DELTA" in os.environ:
        binary = Path(os.environ["GEOSITE_INPUT_DELTA"])
        require(binary.is_absolute() and binary.is_file() and os.access(binary, os.X_OK),
                "GEOSITE_INPUT_DELTA must be an executable absolute file path")
        return None, binary
    return compiled_locked_cli()


@lru_cache(maxsize=1)
def compiled_locked_cli():
    root = Path(__file__).resolve().parents[1]
    tmp = tempfile.TemporaryDirectory(prefix="geosite-locked-cli-")
    suffix = ".exe" if os.name == "nt" else ""
    binary = Path(tmp.name) / ("geosite-delta" + suffix)
    subprocess.run(["go", "-C", root, "build", "-mod=readonly", "-o", binary,
                    "./tools/geosite-delta"], check=True)
    return tmp, binary


def read_lock(path=LOCK):
    raw = path.read_bytes()
    result = subprocess.run([locked_cli()[1], "lock-validate"], input=raw,
                            stderr=subprocess.PIPE)
    require(result.returncode == 0, result.stderr.decode().strip())
    return json.loads(raw)


def reviewed_tree_cli(*args):
    result = subprocess.run([locked_cli()[1], "reviewed-tree", *args],
                            text=True, capture_output=True)
    require(result.returncode == 0, result.stderr.strip())
    return result.stdout


def verify_data_tree(lock, tree):
    expected = lock["domain_list_community"].get("archive_tree_sha256")
    row = v2fly_row(lock)
    try:
        actual = reviewed_tree_cli("digest", tree).strip()
    except (ValueError, OSError) as exc:
        raise SnapshotIntegrityError(row, "archive_invalid", "invalid v2fly archive tree") from exc
    check_snapshot(row, expected and actual == expected, "checksum_mismatch",
                   "v2fly data archive fingerprint mismatch")


def varint(data, offset):
    value = 0
    for shift in range(0, 64, 7):
        if offset == len(data):
            break
        byte = data[offset]
        offset += 1
        if shift == 63 and byte > 1:
            break
        value |= (byte & 127) << shift
        if byte < 128:
            return value, offset
    raise ValueError("invalid GeoSite protobuf varint")


def fields(data, schema):
    offset = 0
    while offset < len(data):
        tag, offset = varint(data, offset)
        number, wire = tag >> 3, tag & 7
        if number not in schema or schema[number] != wire:
            raise ValueError(f"unexpected GeoSite protobuf field {number}/{wire}")
        value, offset = varint(data, offset)
        if wire == 2:
            end = offset + value
            if end > len(data):
                raise ValueError("truncated GeoSite protobuf field")
            value, offset = data[offset:end], end
        yield number, value


def parse_dat(dat, *, go_binary=None):
    if go_binary is None:
        go_binary = locked_cli()[1]
    result = subprocess.run([go_binary, "dat-inventory", dat],
                            text=True, capture_output=True, encoding="utf-8")
    if result.returncode:
        raise ValueError(result.stderr.strip())
    return json.loads(result.stdout)


def load(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if set(data) != {"must_match_ru", "must_not_match_ru"}:
        raise ValueError("invalid routing assertion keys")
    groups = list(data.values())
    if any(not isinstance(group, list) or not group for group in groups):
        raise ValueError("empty routing assertions")
    hosts = [host for group in groups for host in group]
    if any(not isinstance(host, str) or not HOST.fullmatch(host) for host in hosts):
        raise ValueError("invalid assertion hostname")
    if len(set(hosts)) != len(hosts) or not 50 <= len(hosts) <= 100:
        raise ValueError("expected 50–100 distinct routing assertions")
    return data


def matches(host, rules):
    exact = rules.get("domain", [])
    suffix = rules.get("domain_suffix", [])
    return host in exact or any(host == root or host.endswith("." + root) for root in suffix)


def delivery_cli():
    return locked_cli()[1]


def manifest(path, expected_sha):
    result = subprocess.run([delivery_cli(), "delivery", "manifest", path, expected_sha],
                            capture_output=True, text=True)
    if result.returncode:
        raise ValueError(result.stderr.strip())
    return {row["name"]: row["sha256"] for row in json.loads(result.stdout)}


def verify_distribution(seal, expected_sha, repo, summary_path, *, repair_cdn=False,
                        repair_baseline=None):
    args = [delivery_cli(), "delivery", "verify", seal, expected_sha, repo, summary_path]
    request = None
    if repair_cdn:
        args.append("--repair-cdn")
        if repair_baseline is not None:
            args.append("--repair-baseline")
            request = json.dumps(repair_baseline)
    result = subprocess.run(args, input=request, text=True)
    if result.returncode:
        raise SystemExit(1)
    return {"release": 43, "cdn": 38}


REQUESTS = ("dns", "tcp", "tls", "http", "ct", "shodan", "rdap", "whois", "canary")
FIELDS = REQUESTS + ("cache_hits", "cache_lookups")
NOT = "NOT_INSTRUMENTED"


class Counters:
    def __init__(self):
        self.lock = Lock()
        self.values = {k: 0 for k in FIELDS}
        self.missing = set()

    def add(self, key, count=1):
        if key not in FIELDS or type(count) is not int or count < 0:
            raise ValueError("invalid telemetry count")
        with self.lock:
            self.values[key] += count

    def incomplete(self, keys=FIELDS):
        with self.lock:
            self.missing.update(keys)

    def merge(self, report):
        with self.lock:
            for k in FIELDS:
                v = report.get(k) if isinstance(report, dict) else None
                if type(v) is int and v >= 0:
                    self.values[k] += v
                else:
                    self.missing.add(k)

    def snapshot(self):
        with self.lock:
            return {k: NOT if k in self.missing else v for k, v in self.values.items()}


def combine(reports):
    counts = Counters()
    for report in reports:
        counts.merge(report)
    return counts.snapshot()


COUNTERS = Counters()


def shard_operation_counts(path, manifest):
    try:
        files = list(path.rglob("pipeline-operation-counts.jsonl"))
        if len(files) != 1 or files[0].stat().st_size > 1048576:
            return None
        events = [json.loads(line) for line in files[0].read_text().splitlines()]
        if (not events
                or events[0] != dict(event="begin", **{k: manifest[k] for k in ("source_run", "source_sha", "source_attempt")})
                or events[-1] != {"event": "end"}):
            return None
        active = set()
        seen = set()
        reports = []
        for row in events[1:-1]:
            ident = row["id"]
            if row["event"] == "start" and ident not in seen:
                active.add(ident)
                seen.add(ident)
            elif row["event"] == "finish" and ident in active:
                active.remove(ident)
                reports.append(row.get("operation_counts"))
            else:
                return None
        return combine(reports) if not active and reports else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _count(x):
    return type(x) is int and x >= 0


def ratio(n, d, **details):
    val = n / d if _count(n) and _count(d) and d > 0 else None
    out = dict(status="measured" if val is not None else NOT, value=val,
               numerator=n if _count(n) else None, denominator=d if _count(d) else None, **details)
    if val is None:
        out["reason"] = "missing evidence or zero denominator"
    return out


def wilson(success, total, z=1.959963984540054):
    import math
    if not _count(success) or not _count(total) or success > total or total == 0:
        return None
    p = success / total
    a = 1 + z * z / total
    center = (p + z * z / (2 * total)) / a
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / a
    return [max(0.0, center - half), min(1.0, center + half)]


# Wave 3 compatibility helpers for remaining Wave 4-6 Python modules.
GO_EXCLUSION_ARRAYS = (
    ("internal/ruunregistered/domains.go", "domains"),
    ("internal/ruretired/icq.go", "icqNames"),
    ("internal/ruretired/parked.go", "parkedNames"),
    ("internal/ruretired/parked.go", "unicodeAliases"),
)
MANDATORY_BANS = {"habr.com", "4pda.to", "stream.kick.com"}
BANNED = ("habr.com", "4pda.to", "stream.kick.com")
WEAK_SEED_SIGNALS = {
    "DNS_CNAME", "DNS_HTTPS", "DNS_SVCB", "HTTPS_REDIRECT",
    "HTML_CANONICAL", "ASSETLINKS", "MANIFEST",
}


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate cursor key")
        result[key] = value
    return result


def native(command, *args, raw=None, go_binary=None):
    binary = go_binary if go_binary is not None else locked_cli()[1]
    result = subprocess.run([binary, command, *map(str, args)], input=raw, capture_output=True)
    if result.returncode:
        raise ValueError(result.stderr.decode().strip())
    return result.stdout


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


@lru_cache(maxsize=8)
def reviewed_exclusions(root=None):
    root = Path(__file__).resolve().parents[1] if root is None else Path(root)
    result = set(MANDATORY_BANS)
    for filename, name in GO_EXCLUSION_ARRAYS:
        source = (root / filename).read_text(encoding="utf-8")
        blocks = re.findall(r"(?m)^var\s+" + re.escape(name) + r"\s*=\s*\[\.\.\.\]string\s*\{([^}]+)\}", source)
        if len(blocks) != 1:
            raise ValueError("missing or ambiguous Go exclusion array: " + name)
        rows = []
        for raw in blocks[0].splitlines():
            line = raw.split("//", 1)[0].strip()
            if not line:
                continue
            m = re.fullmatch(r'"([^"\\]+)",', line)
            if not m:
                raise ValueError("invalid Go exclusion entry: " + line)
            rows.append(m[1])
        if not rows or len(rows) != len(set(rows)):
            raise ValueError("empty or duplicate Go exclusion array: " + name)
        result.update(rows)
    return frozenset(result)


@lru_cache(maxsize=8)
def canonical_exclusions(root=None):
    root = Path(__file__).resolve().parents[1] if root is None else Path(root)
    names = set(reviewed_exclusions(root))
    registry = root / "data/retired-domains.json"
    if registry.is_file():
        read = w4("retired_domains").read
        names.update(host for host, row in read(registry)["domains"].items()
                     if row["status"] == "retired")
    return frozenset(names | {x.encode("idna").decode("ascii") for x in names})


def excluded_target(host, names=None):
    names = canonical_exclusions() if names is None else names
    labels = host.lower().rstrip(".").split(".")
    return any(".".join(labels[i:]) in names for i in range(len(labels)))


def load_seeds(path):
    import ipaddress
    domain_re = re.compile(r"(?=.{1,253}$)[a-z0-9-]+(?:\.[a-z0-9-]+)+$")
    nonpublic = {"local", "localhost", "internal", "invalid", "test", "example", "onion", "arpa"}
    result = []
    seen = set()
    for n, raw in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        parts = raw.split("\t")
        if len(parts) != 2 or not parts[0].strip():
            raise ValueError(f"invalid seed row {n}")
        name = parts[1].strip().strip(".").lower()
        try:
            name = name.encode("idna").decode("ascii")
            ipaddress.ip_address(name)
            raise ValueError(f"duplicate/invalid seed host at line {n}")
        except ValueError as exc:
            if "duplicate/invalid" in str(exc):
                raise
        except UnicodeError:
            raise ValueError(f"duplicate/invalid seed host at line {n}")
        if (not domain_re.fullmatch(name) or name.rsplit(".", 1)[-1].isdigit()
                or name.rsplit(".", 1)[-1] in nonpublic
                or any(name == x or name.endswith("." + x) for x in BANNED)
                or name in seen):
            raise ValueError(f"duplicate/invalid seed host at line {n}")
        seen.add(name)
        result.append((parts[0].strip(), name))
    if not result or len(result) > 42:
        raise ValueError("expected 1-42 curated seed hosts")
    return result


def core_inventory(folder, *, go_binary=None):
    import ipaddress
    if not folder or not (Path(folder) / "geosite_RU_geoip_upstream.json").is_file():
        return None
    data = json.loads(native("corporate-core", "receipt", folder, go_binary=go_binary))
    return (data["proof"], {int(asn): tuple(value) for asn, value in data["policy"].items()},
            [(ipaddress.ip_network(row["network"]), set(row["origins"])) for row in data["prefixes"]])


def core_snapshot(folder, *, go_binary=None):
    inv = core_inventory(folder, go_binary=go_binary)
    return inv[0] if inv is not None else None


def core_matches_many(queries, prefixes, policy):
    if not queries:
        return {}
    request = dict(policy=policy, prefixes=[dict(network=str(net), origins=sorted(asns))
                                            for net, asns in prefixes], queries=queries)
    result = json.loads(native("corporate-core", "match", raw=json.dumps(request).encode()))
    return {name: (row["asns"], row["groups"]) for name, row in result.items()}


def weak_diagnostic(meta):
    signals = set(meta.get("signals", []))
    kind = meta.get("diagnostic_kind")
    return (kind == "seed_dependency" and bool(meta.get("seeds")) and bool(signals & WEAK_SEED_SIGNALS)
            or kind == "external_inventory" and "EXTERNAL_INVENTORY" in signals
            and meta.get("dns_checked") == "yes")


def corporate_candidates(path, *, core_snapshot=None, policy=None, observed_at=None, go_binary=None):
    from datetime import datetime, timezone
    root = Path(__file__).resolve().parents[1]
    request = dict(path=str(path), seeds=str(Path("data/corporate_discovery_seeds.tsv")),
                   denylist=str(root / "data/shared-infra-denylist.txt"), core=bool(core_snapshot),
                   policy=policy or {}, stamp=observed_at or datetime.now(timezone.utc).isoformat())
    return json.loads(native("corporate-intake", raw=json.dumps(request).encode(), go_binary=go_binary))


def official_candidates(path, *, base, run, attempt, event, rolling_sha, categories,
                        reviews, banned, weekly_holds=(), observed_at=None, go_binary=None):
    from datetime import datetime, timezone
    request = dict(path=str(path), registry="data/official-endpoint-sources.json",
                   source_sha=base, source_run=run, source_attempt=attempt,
                   event=event, rolling_sha256=rolling_sha, categories=categories,
                   reviews=reviews, banned=sorted(banned), weekly_holds=sorted(weekly_holds),
                   stamp=observed_at or datetime.now(timezone.utc).isoformat())
    return json.loads(native("official-intake", "intake", raw=json.dumps(request).encode(), go_binary=go_binary))


def merge_provenance(old, new):
    merged = dict(old)
    merged.update(new)
    for key in ("reasons", "signals", "seeds", "matched_core_asns"):
        if key in old or key in new:
            merged[key] = sorted(set(old.get(key, [])) | set(new.get(key, [])))
    for key, choose in (("first_seen_at", min), ("last_seen_at", max)):
        values = [v for v in (old.get(key), new.get(key)) if v]
        if values:
            merged[key] = choose(values)
    if old.get("first_seen_at") and (not new.get("first_seen_at") or old["first_seen_at"] <= new["first_seen_at"]):
        for key in ("first_source", "first_seen_quality"):
            if key in old:
                merged[key] = old[key]
            else:
                merged.pop(key, None)
    evidence = list(dict.fromkeys(v for v in (old.get("evidence"), new.get("evidence")) if v))
    if evidence:
        merged["evidence"] = "; ".join(evidence)[:2048]
    return merged


def validate_official_input(official, base, run, attempt, event, rolling_sha, *, go_binary=None):
    request = dict(registry="data/official-endpoint-sources.json", report=official,
                   source_sha=base, source_run=run, source_attempt=attempt,
                   event=event, rolling_sha256=rolling_sha)
    native("official-intake", "validate", raw=json.dumps(request).encode(), go_binary=go_binary)


def level0_many(hosts, categories, reviews, banned, weekly_holds=(), *, go_binary=None):
    hosts = list(hosts)
    if not hosts:
        return {}
    request = dict(hosts=hosts, categories=categories, reviews=reviews,
                   banned=sorted(banned), weekly_holds=sorted(weekly_holds))
    result = json.loads(native("official-intake", "level0", raw=json.dumps(request).encode(), go_binary=go_binary))
    return {host: reason or None for host, reason in result.items()}


def maintenance_exclusions():
    from augment_weekly_vpn_plan import excluded_names
    read, PATH = w4("retired_domains").read, w4("retired_domains").PATH
    names = excluded_names()
    if PATH.is_file():
        names = names | {h for h, row in read()["domains"].items() if row["status"] == "retired"}
    return names | {h.encode("idna").decode("ascii") for h in names}


REASON = "russian_trusted_ca_verified"


def shadow_candidates(state, cycle_key, promotions=()):
    from domain_verification_state import verified_cycle
    from weekly_vpn_plan import compacted, valid_host
    selected = {operation["host"] for operation in promotions}
    candidates = []
    for host, row in sorted(state.get("domains", {}).items()):
        if not valid_host(host) or compacted(host) or excluded_target(host):
            continue
        receipts = row.get("success_receipts") or []
        if not receipts:
            continue
        cycle = receipts[-1]
        if (cycle.get("cycle_key") != cycle_key or row.get("cycle_key") != cycle_key
                or str(row.get("last_run_id")) != str(cycle.get("run_id"))
                or not verified_cycle(cycle, {"ALIVE_RU", "INFRA_EXPECTED"}, True)
                or set(map(str, row.get("last_asns", []))) != set(cycle["asns"])):
            continue
        if not all(proof.get("first_tls_trust_store") == "russian_trusted_ca"
                   for proof in cycle["asns"].values()):
            continue
        candidates.append({"host": host, "reason": "russian_trusted_ca_verified",
                           "cycle_key": cycle_key, "verdict": cycle["verdict"],
                           "run_id": str(cycle["run_id"]),
                           "source_sha": cycle["source_sha"],
                           "asns": sorted(cycle["asns"]),
                           "production_selected": host in selected,
                           "production_authorization": False})
    return candidates


def recover(state, tip, cycle, *, go_binary=None):
    import hashlib, io, stat, time, zipfile
    from datetime import date, datetime, timezone
    from domain_verification_state import validate
    from weekly_vpn_scheduler import history_request, history_batch
    from persist_domain_verification import research_backlog
    from weekly_vpn_evidence_contract import validate_identity
    from weekly_vpn_daily_budget import plan_row
    repo = os.environ["GITHUB_REPOSITORY"]
    current = os.environ["GITHUB_RUN_ID"]
    base = os.environ["GITHUB_SHA"]
    deadline = time.monotonic() + 20
    def trusted_run(run):
        return (run.get("path") == ".github/workflows/blank.yml"
                and run.get("head_branch") == "main"
                and run.get("repository", {}).get("full_name") == repo
                and run.get("head_repository", {}).get("full_name") == repo
                and run.get("event") in {"schedule", "workflow_dispatch"}
                and run.get("status") == "completed"
                and type(run.get("id")) is int and run["id"] > 0
                and type(run.get("run_attempt")) is int and run["run_attempt"] > 0
                and re.fullmatch(r"[0-9a-f]{40}", run.get("head_sha", "")) is not None)
    def api(path):
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("prior plan recovery deadline")
        return subprocess.run(["gh", "api", path], check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=min(5, left)).stdout
    def ancestor(sha):
        return subprocess.run(["git", "merge-base", "--is-ancestor", sha, base],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=3).returncode == 0
    def warn():
        print("RESEARCH_RECOVERY prior plan unavailable or rejected; retaining durable State")
    try:
        runs = json.loads(api(f"repos/{repo}/actions/workflows/blank.yml/runs?branch=main&status=completed&per_page=30"))["workflow_runs"]
        runs = [x for x in runs if trusted_run(x) and str(x["id"]) != current][:12]
    except Exception:
        warn()
        return state
    out = state
    for run in runs:
        if time.monotonic() >= deadline:
            warn()
            break
        try:
            if not ancestor(run["head_sha"]):
                continue
            artifacts = json.loads(api(f"repos/{repo}/actions/runs/{run['id']}/artifacts?name=weekly-vpn-effective-plan&per_page=100"))["artifacts"]
            if len(artifacts) != 1:
                continue
            a = artifacts[0]
            if a.get("expired") is not False or type(a.get("id")) is not int or not 0 < a.get("size_in_bytes", 0) <= 8 * 1024 * 1024:
                continue
            raw = api(f"repos/{repo}/actions/artifacts/{a['id']}/zip")
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                files = [x for x in archive.infolist() if x.filename == "manifest.json"]
                if len(files) != 1 or not 0 < files[0].file_size <= 8 * 1024 * 1024 or stat.S_ISLNK(files[0].external_attr >> 16):
                    raise ValueError("invalid prior plan manifest member")
                manifest_raw = archive.read(files[0])
            plan = json.loads(manifest_raw, object_pairs_hook=unique)
            validate_identity(plan, dict(GITHUB_RUN_ID=str(run["id"]), GITHUB_RUN_ATTEMPT=str(run["run_attempt"]),
                                         GITHUB_SHA=run["head_sha"], GITHUB_EVENT_NAME=run["event"]))
            plan_row(plan, hashlib.sha256(manifest_raw).hexdigest())
            recovered = research_backlog(out, plan)
            nxt = dict(out)
            queue = dict(out.get("research_queue", {}))
            for host, meta in recovered["research_queue"].items():
                queue[host] = merge_provenance(meta, queue.get(host, {}))
            nxt["research_queue"] = queue
            seen = dict(out.get("scheduler_seen", {}))
            for host, day in recovered["scheduler_seen"].items():
                seen[host] = min(day, seen.get(host, day))
            nxt["scheduler_seen"] = seen
            first = dict(out.get("scheduler_first_observation", {}))
            origins = recovered["scheduler_first_observation"]
            requests = [history_request(first.get(host, {}), research=meta) for host, meta in origins.items()]
            first.update(zip(origins, history_batch(requests, go_binary=go_binary)))
            nxt["scheduler_first_observation"] = first
            validate(nxt)
            out = nxt
        except Exception:
            warn()
    return out


# Wave 4 compatibility shims for remaining Wave 5-6 Python modules (deleted in Wave 6).
_W4_SOURCES = {'parking_fingerprints': '"""Versioned, conservative parking observations. No rule authorization."""\nimport json\nimport re\nfrom pathlib import Path\nfrom functools import lru_cache\n\nCATEGORIES = frozenset(("dns_ns", "dns_cname", "ip_asn", "http_redirect",\n                        "tls_cert", "html_content", "registry_status"))\nREGISTRY_PATH = Path(__file__).resolve().parents[1] / "data" / "parking-fingerprints.json"\nREGISTRY = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))\nif (REGISTRY.get("schema_version") != 1 or set(REGISTRY.get("categories", {})) != CATEGORIES\n        or REGISTRY["categories"]["ip_asn"]["strong"]):\n    raise ValueError("unsupported parking registry")\nfor category, strengths in REGISTRY["categories"].items():\n    if set(strengths) != {"strong", "supporting"}:\n        raise ValueError("invalid parking strengths")\n    for strength, entries in strengths.items():\n        for item in entries:\n            if item["match"] not in {"suffix", "exact", "regex"}:\n                raise ValueError("invalid parking matcher")\n            if item["match"] == "regex":\n                re.compile(item["value"], re.I | re.S)\n\ndef entries(category, strength=None):\n    groups = REGISTRY["categories"][category]\n    return groups[strength] if strength else groups["strong"] + groups["supporting"]\n\ndef _execute(raw):\n    from locked_geosite_inputs import native\n    return json.loads(native("vpn-evidence", "parking", REGISTRY_PATH, raw=raw))\n\n\n@lru_cache(maxsize=512)\ndef _cached(raw):\n    # Cache immutable serialized results, not mutable caller-visible lists.\n    return json.dumps(_execute(raw))\n\n\ndef _call(mode, **fields):\n    raw = json.dumps(dict(mode=mode, **fields), ensure_ascii=True, allow_nan=False).encode()\n    if len(raw) <= 2048:\n        return json.loads(_cached(raw))\n    return _execute(raw)\n\n\ndef matches(category, values):\n    return _call("matches", category=category, values=list(values))\n\n\ndef redirect_signals(url):\n    return _call("redirect", url=url)\n\n\ndef confirmed_parked(signals):\n    # Historical callers may omit diagnostic excerpts.\n    return _call("confirmed", signals=list(signals))\n\n\ndef page_markers(text, title=""):\n    return _call("page", body=text[:65536], title=title)\n\n\ndef registry_signals(registration, host):\n    if not isinstance(registration, dict):\n        return []\n    return _call("registry", registration=registration, host=host)\n\n\ndef inspected_body(h):\n    return _call("inspected", hop=h)\n\n\ndef hop_signals(h):\n    return _call("hop", hop=h)\n', 'retired_domains': '"""P1.1.2 registry model; shadow only until atomic apply and build filtering."""\nfrom datetime import date,timedelta\nfrom hashlib import sha256\nfrom pathlib import Path\nimport json\nimport re\nfrom weekly_vpn_plan import valid_host, compacted\n\nPATH=Path("data/retired-domains.json")\nREVIEW_DAYS=14\nMAX_DOMAINS=20000\nSHA=re.compile(r"[0-9a-f]{64}")\nRULE_FIELDS={"rule","reason","status","excluded_on","next_review_on","evidence_sha256","operation_id","original_sources","history"}\n\ndef canonical(value):\n    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()\n\ndef checked_date(s):\n    d=date.fromisoformat(s)\n    if d.isoformat()!=s:\n        raise ValueError("invalid registry date")\n    return d\n\ndef unique_pairs(pairs):\n    out={}\n    for k,v in pairs:\n        if k in out:\n            raise ValueError("duplicate registry key")\n        out[k]=v\n    return out\n\ndef operation_id(host,rule,day,evidence):\n    # The R10.9 transaction identity binds target commit hashes; embedding\n    # it in the target tree would be circular. The journal will bind this\n    # independent operation ID instead.\n    return sha256(canonical(dict(host=host,rule=rule,excluded_on=day,evidence_sha256=evidence))).hexdigest()\n\ndef recovery_event(entry,day,evidence):\n    if (entry["rule"].startswith("domain:") or not isinstance(day,str) or not isinstance(evidence,str)\n            or checked_date(day)<checked_date(entry["next_review_on"]) or not SHA.fullmatch(evidence)):\n        raise ValueError("invalid recovery evidence or scope")\n    result=dict(operation_id=entry["operation_id"],restored_on=day,evidence_sha256=evidence)\n    return dict(result,recovery_id=sha256(canonical(result)).hexdigest())\n\ndef validate(reg):\n    if (not isinstance(reg,dict) or set(reg) not in ({"schema_version","domains"},{"schema_version","domains","completed"})\n            or type(reg["schema_version"]) is not int or reg["schema_version"]!=1\n            or not isinstance(reg["domains"],dict) or len(reg["domains"])>MAX_DOMAINS):\n        raise ValueError("invalid retirement registry")\n    completed=reg.get("completed",{})\n    if not isinstance(completed,dict) or not set(completed)<=set(reg["domains"]) or any(not isinstance(v,list) or not v for v in completed.values()):\n        raise ValueError("invalid completed retirement generations")\n    if len(reg["domains"])+sum(map(len,completed.values()))>MAX_DOMAINS:\n        raise ValueError("retirement generation cap")\n    seen=set()\n    for h,current in reg["domains"].items():\n        previous=None\n        for row in completed.get(h,[])+[current]:\n            validate_entry(h,row)\n            if row["operation_id"] in seen or (previous is not None and (previous["status"]!="restored" or checked_date(row["excluded_on"])<checked_date(previous["history"][0]["restored_on"])+timedelta(days=1))):\n                raise ValueError("duplicate or overlapping retirement generations")\n            seen.add(row["operation_id"]);previous=row\n    return reg\n\ndef validate_entry(h,row):\n        if (not isinstance(h,str) or not valid_host(h) or compacted(h)\n                or not isinstance(row,dict) or set(row)!=RULE_FIELDS\n                or row["rule"] not in {"full:"+h,"domain:"+h}\n                or row["reason"] not in {"confirmed_parked","confirmed_service_closed"} or row["status"] not in {"retired","restored"}\n                or not isinstance(row["evidence_sha256"],str) or not SHA.fullmatch(row["evidence_sha256"])):\n            raise ValueError("invalid retired rule: "+str(h))\n        day=checked_date(row["excluded_on"]); due=checked_date(row["next_review_on"])\n        if due<day+timedelta(days=REVIEW_DAYS) or row["operation_id"]!=operation_id(h,row["rule"],row["excluded_on"],row["evidence_sha256"]):\n            raise ValueError("invalid retirement identity or review date")\n        sources=row["original_sources"]\n        if (not isinstance(sources,list) or not 1<=len(sources)<=64\n                or any(not isinstance(x,str) or not x or len(x)>200 for x in sources)\n                or sources!=sorted(set(sources))):\n            raise ValueError("missing source attribution")\n        history=row["history"]\n        if row["status"]=="retired":\n            if history!=[]:\n                raise ValueError("unexpected active retirement history")\n        elif (not isinstance(history,list) or len(history)!=1 or not isinstance(history[0],dict)\n                or history[0]!=recovery_event(row,history[0].get("restored_on"),history[0].get("evidence_sha256"))):\n            raise ValueError("invalid restoration history")\n\ndef read(path=PATH):\n    if not path.is_file() or path.is_symlink() or path.stat().st_size>16*1024*1024:\n        raise ValueError("invalid registry file")\n    return validate(json.loads(path.read_text(encoding="utf-8"),object_pairs_hook=unique_pairs))\n\ndef proposal(host,rule,day,evidence_sha256,sources,*,reason="confirmed_parked"):\n    result=dict(rule=rule,reason=reason,status="retired",\n                excluded_on=day,next_review_on=(checked_date(day)+timedelta(days=REVIEW_DAYS)).isoformat(),\n                evidence_sha256=evidence_sha256,operation_id=operation_id(host,rule,day,evidence_sha256),\n                original_sources=sorted(set(sources)),history=[])\n    validate(dict(schema_version=1,domains={host:result}))\n    return result\n\ndef retired_again(reg,host,entry):\n    from copy import deepcopy\n    out=deepcopy(validate(reg))\n    validate_entry(host,entry)\n    prior=out["domains"].get(host)\n    if entry["status"]!="retired" or conflicts(out,entry["rule"]):\n        raise ValueError("active retirement conflict")\n    if prior:\n        if prior["status"]!="restored" or checked_date(entry["excluded_on"])<checked_date(prior["history"][0]["restored_on"])+timedelta(days=1):\n            raise ValueError("repeat retirement requires a fresh post-recovery cycle")\n        out.setdefault("completed",{}).setdefault(host,[]).append(prior)\n    out["domains"][host]=entry\n    return validate(out)\n\ndef restored(reg,host,event):\n    from copy import deepcopy\n    out=deepcopy(validate(reg))\n    row=out["domains"][host]\n    if row["status"]!="retired" or event!=recovery_event(row,event["restored_on"],event["evidence_sha256"]):\n        raise ValueError("invalid or duplicate recovery")\n    row.update(status="restored",history=[event])\n    return validate(out)\n\ndef due(reg,today,limit=40):\n    validate(reg)\n    d=checked_date(today)\n    if type(limit) is not int or not 0<=limit<=40:\n        raise ValueError("invalid review cap")\n    return sorted((h for h,r in reg["domains"].items()\n                   if r["status"]=="retired" and checked_date(r["next_review_on"])<=d),\n                  key=lambda h:(reg["domains"][h]["next_review_on"],h))[:limit]\n\ndef conflicts(reg,rule):\n    """Report overlaps, not a build filter. Never silently broaden full loss."""\n    validate(reg)\n    kind,sep,host=rule.partition(":")\n    if not sep or kind not in {"full","domain"} or not valid_host(host):\n        raise ValueError("invalid candidate rule")\n    result=[]\n    for h,row in sorted(reg["domains"].items()):\n        if row["status"]!="retired":\n            continue\n        suffix=row["rule"].startswith("domain:")\n        if host==h or (suffix and host.endswith("."+h)) or (kind=="domain" and h.endswith("."+host)):\n            result.append(h)\n    return result\n', 'maintenance_closure': '"""Independent report-only closure evidence; never a production verdict.\n\nA shutdown notice, HTTP 410 alone, or a generic parking page is insufficient.\nRequire exact-host verified HTTPS, permanent HTTP 410, a visible shutdown\nnotice, and an independent strong DNS parking fingerprint on each RU exit.\n"""\nfrom urllib.parse import urlsplit\n\nfrom parking_fingerprints import inspected_body, matches, page_markers\nfrom parking_lifecycle import REGISTRY_PATH, REGISTRY_SHA\nfrom weekly_vpn_classify import classify, valid_tls_trust\n\nMARKERS={"shutdown_ru","icq_shutdown"}\nDNS_FINGERPRINTS={"dns_ns":"registrar_parking_dns","dns_cname":"parking_cname"}\n\n\ndef observation(obs):\n    try:\n        if classify(obs)[0]!="UNKNOWN" or obs.get("error") or len(obs.get("hops",[]))!=1:\n            return None\n        h=obs["hops"][0]\n        url=urlsplit(h["url"])\n        if (url.scheme!="https" or url.hostname!=obs.get("host") or url.username is not None\n                or url.password is not None or url.port not in (None,443)\n                or url.path not in ("","/") or url.query or url.fragment\n                or h["url"]!=obs.get("final_url")\n                or h.get("error") or h.get("truncated") is not False\n                or h.get("tcp") is not True or h.get("tls") is not True\n                or not valid_tls_trust(h,required=True) or h.get("http")!=410\n                or "html" not in (h.get("headers") or {}).get("content-type","").lower()\n                or not inspected_body(h)):\n            return None\n        markers=sorted({s["id"] for s in page_markers(str(h.get("body_sample","")),str(h.get("title","")))\n                        if s["id"] in MARKERS})\n        dns=[]\n        for category,fingerprint in DNS_FINGERPRINTS.items():\n            values=h.get(category)\n            if isinstance(values,list) and any(s["id"]==fingerprint and s["strength"]=="strong"\n                                                for s in matches(category,values)):\n                dns.append(category)\n        if not markers or not dns:\n            return None\n        return {"registry_sha256":REGISTRY_SHA,"http_status":410,"markers":markers,\n                "dns_categories":sorted(dns),"dns_fingerprints":sorted(DNS_FINGERPRINTS[c] for c in dns)}\n    except (ValueError,TypeError,KeyError,AttributeError):\n        return None\n\n\ndef valid_receipt(cycle,verify,*,current=True):\n    from domain_verification_state import typed_receipts\n    return typed_receipts("closure", [cycle], verify=verify, registry=str(REGISTRY_PATH), current=current)\n\n\ndef current_streak(row,cycle,verify):\n    """One current, independently corroborated published closure receipt."""\n    from domain_verification_state import typed_receipts\n    receipts=row.get("parking_receipts",row.get("failure_receipts",[]))[-1:]\n    if row.get("cycle_key")==cycle and typed_receipts("closure", receipts, verify=verify,\n            registry=str(REGISTRY_PATH), current=True, row=row):\n        return receipts\n    return None\n', 'parking_lifecycle': '"""P1.1.2 parking evidence and shadow readiness, never rule authorization."""\nfrom hashlib import sha256\nfrom functools import lru_cache\nfrom urllib.parse import urlsplit\nimport json\nimport re\nfrom parking_fingerprints import REGISTRY_PATH, confirmed_parked, hop_signals\nfrom weekly_vpn_classify import classify, valid_tls_trust\n\nREGISTRY_SHA=sha256(REGISTRY_PATH.read_bytes()).hexdigest()\nCATEGORIES={"dns_ns","dns_cname","tls_cert","html_content"}\nWEAK={"default_hosting","lander_script","shutdown_ru","icq_shutdown","lander_path"}\nSTATES={"parking_quarantine","ready_for_parked_exclusion"}\n\ndef observation(obs):\n    # Phase A deliberately restricts authorization evidence to exact-host\n    # direct, complete verified HTTPS. Other PARKED signals are diagnostic.\n    if classify(obs)[0]!="PARKED" or obs.get("error"):\n        return None\n    hops=obs.get("hops") or []\n    if len(hops)!=1:\n        return None\n    h=hops[0]\n    try:\n        u=urlsplit(h.get("url",""))\n        if (u.scheme!="https" or u.hostname!=obs.get("host") or u.port not in (None,443)\n                or u.username is not None or u.password is not None or h.get("url")!=obs.get("final_url")):\n            return None\n    except (TypeError,ValueError):\n        return None\n    if (h.get("error") or h.get("tcp") is not True or h.get("tls") is not True\n            or h.get("tls_verified") is not True or not valid_tls_trust(h,required=True)\n            or h.get("truncated") is True or type(h.get("http")) is not int or not 200<=h["http"]<300):\n        return None\n    signals=[s for s in hop_signals(h) if s["category"] in CATEGORIES and s["id"] not in\n             WEAK]\n    if not confirmed_parked(signals):\n        return None\n    return dict(registry_sha256=REGISTRY_SHA,categories=sorted({s["category"] for s in signals}),\n                strong_page=any(s["category"]=="html_content" and s["strength"]=="strong" for s in signals),\n                fingerprints=sorted({s["id"] for s in signals}))\n\ndef _proof(rs, verify, *, current=True, row=None):\n    from domain_verification_state import typed_receipts\n    return typed_receipts("parking", rs, verify=verify, registry=str(REGISTRY_PATH),\n                          current=current, row=row)\n\ndef valid_receipt(c,verify,*,current=True):\n    return _proof([c],verify,current=current)\n\ndef consecutive(rs,verify,*,current=True):\n    return _proof(rs,verify,current=current)\n\ndef retirement_reason(receipts):\n    return "confirmed_service_closed" if receipts[-1]["verdict"]=="UNKNOWN" else "confirmed_parked"\n\ndef current_receipts(row,cycle,verify):\n    return row.get("cycle_key")==cycle and _proof(row.get("parking_receipts",[]),verify,row=row)\n\ndef update_parking(row,previous,cycle,*,eligible,continuous,verify):\n    # Single-row compatibility entry point for callers and test fixtures.\n    if not eligible:\n        return\n    from domain_verification_state import _receipt_ips, verified_cycle\n    old=(previous or {}).get("parking_receipts",[]) if continuous else []\n    if verify is not None and verify is not verified_cycle:\n        if not verify(cycle,{cycle.get("verdict")},True):\n            return\n        if not all(verify(c,{c.get("verdict")},True) for c in (old+[cycle])[-3:]):\n            old=[]\n    job=dict(eligible=True,continuous=continuous,cycle=cycle,previous={"parking_receipts":old},\n             public_ips=sorted(_receipt_ips(old+[cycle])))\n    patch=parking_patches([job])[0]\n    if patch is not None:\n        row.update(patch)\n\ndef parking_patches(requests):\n    """Apply verified shadow receipts in bounded native batches."""\n    from locked_geosite_inputs import native\n    result=[]\n    for start in range(0,len(requests),128):\n        batch=requests[start:start+128]\n        raw=json.dumps(dict(registry=str(REGISTRY_PATH),rows=batch),allow_nan=False).encode()\n        patches=json.loads(native("vpn-effective-plan","state-parking",raw=raw))\n        fields={"parking_receipts","consecutive_parking_cycles","parking_first_seen_at",\n                "parking_last_seen_at","quarantine_status","parking_shadow_only"}\n        if (not isinstance(patches,list) or len(patches)!=len(batch)\n                or any(p is not None and (not isinstance(p,dict) or set(p)!=fields) for p in patches)):\n            raise ValueError("invalid native parking patch")\n        result.extend(patches)\n    return result\n\ndef validate_parking(row,verify):\n    rs=row.get("parking_receipts"); status=row["quarantine_status"]\n    if rs is None:\n        if status in STATES:\n            raise ValueError("parking status without receipts")\n        return\n    retired=status=="excluded" and row.get("parking_shadow_only") is False\n    if retired:\n        from retired_domains import operation_id, canonical\n        evidence=sha256(canonical(dict(cycles=rs,scope=row.get("parking_scope")))).hexdigest()\n        if (row.get("rule_type")!="full:" or row.get("retirement_operation_id")!=operation_id(\n                row["domain"],row["rule_type"]+row["domain"],row["cycle_key"],evidence)\n                or not re.fullmatch(r"[0-9a-f]{40}",str(row.get("applied_commit",""))) or not valid_scope(row)):\n            raise ValueError("invalid applied retirement State")\n    if (not _proof(rs,verify,current=False,row=row) or type(row.get("consecutive_parking_cycles")) is not int\n            or row["consecutive_parking_cycles"]!=len(rs) or (not retired and row.get("parking_shadow_only") is not True)\n            or (not retired and status not in STATES)\n            or row.get("parking_first_seen_at")!=rs[0]["checked_at"] or row.get("parking_last_seen_at")!=rs[-1]["checked_at"]):\n        raise ValueError("invalid parking shadow state")\n    if "parking_scope" in row and ((status!="ready_for_parked_exclusion" and not retired) or not valid_scope(row)):\n        raise ValueError("invalid or stale parking scope")\n\ndef parking_scope_hosts(domains, missing_hosts, pending_hosts, day, run):\n    """Select at most ten fresh exact-host scope checks using the Go planner."""\n    from locked_geosite_inputs import native\n    projected={}\n    for host,row in domains.items():\n        projected[host]={\n            "quarantine_status":row.get("quarantine_status"),\n            "rule_type":row.get("rule_type"),\n            "cycle_key":row.get("cycle_key"),\n            "last_run_id":row.get("last_run_id"),\n            "has_scope":bool(row.get("parking_scope")),\n        }\n    request=dict(day=str(day),run_id=str(run),limit=10,domains=projected,\n                 missing=sorted(set(missing_hosts)),pending=sorted(set(pending_hosts)))\n    raw=json.dumps(request,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode()\n    result=json.loads(native("vpn-effective-plan","parking-scope-select",raw=raw))\n    if (not isinstance(result,list) or len(result)>10\n            or any(not isinstance(host,str) or host not in projected for host in result)\n            or result!=sorted(set(result))):\n        raise ValueError("invalid native parking scope selection")\n    return result\n\n\n@lru_cache(maxsize=4096)\ndef _native_scope_valid(host, cycle, run, scope_json):\n    # The JSON string is an immutable cache key. Go validates this minimal\n    # registry projection with the same pinned PSL used by registration audit.\n    from promotion_transaction_journal import journal_release\n    scope=json.loads(scope_json)\n    return journal_release("evidence-scope", host=host, cycle_key=cycle,\n                           run_id=run, scope=scope) is True\n\n\ndef valid_scope(row, *, root_for=None):\n    """Validate current DNS/RDAP registration identity through the Go boundary.\n\n    Registration is independent corroboration for the exact host only; it is\n    never parking evidence or publication authorization.\n    """\n    try:\n        scope=row["parking_scope"]\n        host=row["domain"]\n        cycle=row["cycle_key"]\n        run=str(row["last_run_id"])\n        registration=scope["registration"]\n        root=registration["registrable_domain"]\n        if root_for is not None and root_for(host)!=root:\n            return False\n        scope_json=json.dumps(scope,ensure_ascii=True,sort_keys=True,\n                              separators=(",",":"),allow_nan=False)\n        return _native_scope_valid(host,cycle,run,scope_json)\n    except (KeyError,ValueError,TypeError,AttributeError,OverflowError):\n        return False\n', 'parking_monitor': '"""Bounded monitoring of published exact rules, including restored names."""\nfrom weekly_vpn_plan import valid_host,compacted\n\nCOHORT="published_parking"\nCAP=10\n\ndef historical_row(state,host,oid):\n    row=state["domains"].get(host,{})\n    if row.get("retirement_operation_id")==oid:\n        return row\n    return state.get("retirement_archive",{}).get(oid,{})\n\ndef monitor_archive_request(state,host,registry,day):\n    row=state["domains"].get(host,{})\n    oid=row.get("retirement_operation_id")\n    status=row.get("quarantine_status")\n    archive_key="retirement_archive" if status=="excluded" else "promotion_archive"\n    key=oid if status=="excluded" else host\n    request=dict(host=host,row=row,entry=registry["domains"].get(host,{}),\n                 applied=state.get("recovery_applied",{}).get(oid,{}),day=day,\n                 exists=key in state.get(archive_key,{}))\n    if status=="promoted":\n        from domain_verification_state import utc_time\n        try:\n            request["row"]={**row,"applied_at":utc_time(row["applied_at"]).isoformat()}\n        except (KeyError,TypeError,ValueError,AttributeError):\n            pass\n    return request\n\ndef apply_monitor_archive(state,host,action):\n    row=state["domains"].get(host,{})\n    oid=row.get("retirement_operation_id")\n    status=row.get("quarantine_status")\n    archive_key="retirement_archive" if status=="excluded" else "promotion_archive"\n    key=oid if status=="excluded" else host\n    if not action:\n        return False\n    if action not in ("retirement","promotion") or (action=="retirement") != (status=="excluded"):\n        raise ValueError("invalid monitor archive result")\n    state.setdefault(archive_key,{})[key]=row\n    del state["domains"][host]\n    return True\n\ndef due_hosts(registry,state,exact,roots,archive,day,*,allowed,limit=CAP,go_binary=None):\n    from weekly_vpn_scheduler import lifecycle_request\n    names=sorted(set(exact))\n    return lifecycle_request("monitor-due",registry,state,day,limit=limit,go_binary=go_binary,\n                             exact=names,roots=sorted(set(roots)),archive=sorted(set(archive)),\n                             allowed=[h for h in names if valid_host(h) and not compacted(h) and allowed(h)])\n', 'parking_recovery': '"""P1.1.2 recovery observations, deliberately separate from applied history."""\nfrom datetime import date,timedelta\nfrom retired_domains import validate as validate_registry\nfrom weekly_vpn_classify import DEGRADED\nRECOVERY_SUCCESS={"ALIVE_RU"}\nfrom locked_geosite_inputs import matches\n\nRECOVERY_CAP=10\nCOHORT="retired_recovery"\nSTATES={"retired_waiting","recovery_quarantine","ready_for_recovery"}\n\ndef eligible_entry(host,entry,state):\n    row=state["domains"].get(host,{})\n    return (entry.get("status")=="retired" and entry.get("rule")=="full:"+host\n            and row.get("quarantine_status")=="excluded" and row.get("parking_shadow_only") is False\n            and row.get("retirement_operation_id")==entry.get("operation_id")\n            and entry.get("operation_id") not in state.get("recovery_applied",{}))\n\ndef due_hosts(registry,state,cycle,*,limit=RECOVERY_CAP,go_binary=None):\n    from weekly_vpn_scheduler import lifecycle_request\n    return lifecycle_request("recovery-due",registry,state,cycle,limit=limit,go_binary=go_binary)\n\ndef valid_receipt(host,receipt):\n    from domain_verification_state import typed_receipts\n    return typed_receipts("recovery", [receipt], host=host)\n\ndef current_reasons(host,receipt,seeds,traffic):\n    from domain_verification_state import reason_set\n    return reason_set(host,receipt,"corporate_audit",seeds or set(),traffic or {})\n\ndef consecutive(host,receipts):\n    from domain_verification_state import typed_receipts\n    return typed_receipts("recovery", receipts, host=host)\n\ndef validate_state(state):\n    rows=state.get("recovery_observations",{})\n    if not isinstance(rows,dict) or len(rows)>20000:\n        raise ValueError("invalid recovery State map")\n    for h,r in rows.items():\n        old=state["domains"].get(h,{})\n        if (not isinstance(r,dict) or set(r)!={"operation_id","status","last_cycle","last_run_id","next_check_on","receipts"}\n                or old.get("quarantine_status")!="excluded" or old.get("parking_shadow_only") is not False\n                or r["operation_id"]!=old.get("retirement_operation_id") or r["status"] not in STATES\n                or not str(r["last_run_id"]).isdecimal()):\n            raise ValueError("invalid recovery State row")\n        day=date.fromisoformat(r["last_cycle"]);due=date.fromisoformat(r["next_check_on"])\n        rs=r["receipts"]\n        count={"retired_waiting":0,"recovery_quarantine":1,"ready_for_recovery":2}[r["status"]]\n        if (not isinstance(rs,list) or len(rs)!=count or due!=day+timedelta(days=1 if count else 14)\n                or (count and (not consecutive(h,rs) or rs[-1]["cycle_key"]!=r["last_cycle"]\n                               or str(rs[-1]["run_id"])!=str(r["last_run_id"])))):\n            raise ValueError("invalid recovery streak")\n    applied=state.get("recovery_applied",{})\n    if not isinstance(applied,dict) or len(applied)>20000:\n        raise ValueError("invalid recovery applied map")\n    from retired_domains import canonical,SHA\n    from hashlib import sha256\n    from domain_verification_state import utc_time,OID\n    from parking_monitor import historical_row\n    for oid,a in applied.items():\n        if (not isinstance(a,dict) or set(a)!={"host","rule","operation_id","recovery_event","observation","reasons","applied_commit","applied_at"}\n                or not SHA.fullmatch(oid) or a["operation_id"]!=oid or not OID.fullmatch(a["applied_commit"])):\n            raise ValueError("invalid applied recovery identity")\n        h=a["host"]; old=historical_row(state,h,oid)\n        obs=a["observation"]; rs=obs["receipts"]; reasons=a["reasons"]\n        if ((h in rows and rows[h].get("operation_id")==oid) or old.get("domain")!=h or old.get("retirement_operation_id")!=oid or old.get("quarantine_status")!="excluded"\n                or old.get("parking_shadow_only") is not False or a["rule"]!="full:"+h or obs.get("operation_id")!=oid\n                or obs.get("status")!="ready_for_recovery" or len(rs)!=2 or not consecutive(h,rs)\n                or obs.get("last_cycle")!=rs[-1]["cycle_key"] or str(obs.get("last_run_id"))!=str(rs[-1]["run_id"])\n                or not isinstance(reasons,list) or not reasons or reasons!=sorted(set(reasons))\n                or not set(reasons)<=set(rs[0]["reasons"])&set(rs[1]["reasons"])):\n            raise ValueError("invalid applied recovery proof")\n        utc_time(a["applied_at"])\n        event=dict(operation_id=oid,restored_on=obs["last_cycle"],evidence_sha256=sha256(canonical(dict(cycles=rs,reasons=reasons))).hexdigest())\n        if a["recovery_event"]!=dict(event,recovery_id=sha256(canonical(event)).hexdigest()):\n            raise ValueError("applied recovery event mismatch")\n\ndef recovery_request(state,registry,report,r,*,seeds,traffic):\n    # The caller supplies the validated registry and independently classified\n    # public addresses. Native code checks binding, due date and proof.\n    from domain_verification_state import _receipt_ips,utc_time\n    h=r["host"]\n    entry=registry["domains"].get(h,{})\n    old=state["domains"].get(h,{})\n    prior=state.get("recovery_observations",{}).get(h,{})\n    request=dict(host=h,report={k:report.get(k) for k in\n                 ("event","cycle_key","evidence_contract","plan_sha256","source_sha")},\n                 row={k:r.get(k) for k in ("retirement_operation_id","rule_type","published_rule",\n                      "utls_complete","last_checked_at","asn_verdicts","cycle_evidence","verdict",\n                      "direct_reasons","research","core_snapshot","contradictory")},\n                 entry={k:entry.get(k) for k in ("status","rule","operation_id","next_review_on")},\n                 domain={k:old.get(k) for k in ("quarantine_status","parking_shadow_only","retirement_operation_id")},\n                 prior=prior,applied=entry.get("operation_id") in state.get("recovery_applied",{}),\n                 public_ips=sorted(_receipt_ips(prior.get("receipts",[])+[{"asns":r.get("cycle_evidence",{})}])),\n                 seeds=sorted(seeds or set()),traffic=sorted(traffic or {}))\n    request["report"]["source_run"]=str(report.get("source_run"))\n    try:\n        request["row"]["last_checked_at"]=utc_time(r["last_checked_at"]).isoformat()\n    except (KeyError,TypeError,ValueError,AttributeError):\n        pass  # The native due check rejects invalid timestamps when needed.\n    return request\n\ndef apply_recovery(state,h,entry,patch):\n    if patch is None:\n        return False\n    fields={"operation_id","status","last_cycle","last_run_id","next_check_on","receipts"}\n    if not isinstance(patch,dict) or set(patch)!=fields or patch["operation_id"]!=entry.get("operation_id"):\n        raise ValueError("invalid native recovery patch")\n    state.setdefault("recovery_observations",{})[h]=patch\n    return True\n\ndef record(state,registry,report,r,*,seeds,traffic):\n    import json\n    from locked_geosite_inputs import native\n    h=r["host"]\n    request=recovery_request(state,registry,report,r,seeds=seeds,traffic=traffic)\n    patch=json.loads(native("vpn-effective-plan","state-recovery-record",\n                            raw=json.dumps(request,allow_nan=False).encode()))\n    return apply_recovery(state,h,request["entry"],patch)\n\ndef shadow_plan(registry,state,categories,reviews,banned,cycle,*,seeds,traffic):\n    validate_registry(registry)\n    proposals=[];holds=[]\n    for h,r in sorted(state.get("recovery_observations",{}).items()):\n        if r["status"]!="ready_for_recovery":\n            continue\n        entry=registry["domains"].get(h,{})\n        reason=None\n        if r["last_cycle"]!=cycle:\n            reason="recovery_stale_cycle"\n        elif not eligible_entry(h,entry,state) or r["operation_id"]!=entry["operation_id"]:\n            reason="recovery_registry_mismatch"\n        elif reviews.get(h) in {"reject","hold"} or any(h==x or h.endswith("."+x) for x in banned):\n            reason="recovery_policy_conflict"\n        elif any(matches(h,rules) for rules in categories.values()):\n            reason="recovery_existing_or_protected_coverage"\n        elif not consecutive(h,r["receipts"]):\n            reason="recovery_missing_receipts"\n        else:\n            reasons=current_reasons(h,r["receipts"][0],seeds,traffic)&current_reasons(h,r["receipts"][1],seeds,traffic)\n            if not reasons: reason="recovery_no_current_consistent_ru_reason"\n        if reason:\n            holds.append(dict(host=h,reason=reason))\n        else:\n            proposals.append(dict(host=h,rule="full:"+h,operation_id=entry["operation_id"],reasons=sorted(reasons),\n                                  cycles=r["receipts"],decision="shadow_only_pending_recovery_transaction"))\n    return dict(authorization=False,proposals=proposals,holds=holds)\n', 'parking_retirement_plan': '"""Parking retirement planning. No writes or production authorization."""\nfrom hashlib import sha256\nfrom pathlib import Path\nfrom domain_verification_state import published, verified_cycle\nfrom parking_lifecycle import current_receipts, retirement_reason, valid_scope\nfrom retired_domains import canonical, conflicts, proposal, validate\nfrom locked_geosite_inputs import matches\n\ndef sources_for(root,host):\n    result=[]\n    for p in ("local/ru.txt","data/v11-approved-effective-ru.txt"):\n        path=root/p\n        if not path.is_file():\n            continue\n        for line in path.read_text(encoding="utf-8").splitlines():\n            value=line.split("#",1)[0].strip().lower()\n            if value in ("domain:"+host,"domain-suffix,"+host):\n                return []  # never silently delete a broader declared source\n            if value in ("full:"+host,"domain-full,"+host,host) and p not in result:\n                result.append(p)\n    return result if "data/v11-approved-effective-ru.txt" in result else []\n\ndef shadow_plan(state,categories,reviews,banned,registry,cycle,*,golden=(),root_for,sources):\n    validate(registry)\n    ru=categories["RU"]\n    full=set(ru.get("domain",[])); suffix=set(ru.get("domain_suffix",[]))\n    proposals=[]; holds=[]\n    for host,row in sorted(state["domains"].items()):\n        if row.get("quarantine_status")!="ready_for_parked_exclusion":\n            continue\n        receipts=row.get("parking_receipts",[])\n        reason=None\n        if row.get("cycle_key")!=cycle:\n            reason="parking_stale_cycle"\n        elif not published(row) or row.get("parking_shadow_only") is not True or not current_receipts(row,cycle,verified_cycle):\n            reason="parking_missing_current_verified_receipts"\n        elif row["rule_type"]!="full:":\n            # A parked apex does not establish that its entire suffix is\n            # unused. An exhaustive child-service proof is not available.\n            reason="parking_suffix_requires_scope_review"\n        elif host not in full or any(host==x or host.endswith("."+x) for x in suffix):\n            reason="parking_not_exact_published_or_covered_by_parent"\n        elif host in golden or host in reviews or any(host==x or host.endswith("."+x) for x in banned):\n            reason="parking_protected_or_reviewed"\n        elif any(matches(host,rules) for cat,rules in categories.items() if cat!="RU"):\n            reason="parking_protected_category"\n        elif root_for(host) is None:\n            reason="parking_registrable_scope_unknown"\n        elif conflicts(registry,"full:"+host):\n            reason="parking_registry_conflict"\n        elif registry["domains"].get(host,{}).get("status")=="restored" and (\n                registry["domains"][host]["operation_id"] not in state.get("retirement_archive",{})\n                or receipts[0]["cycle_key"]<=registry["domains"][host]["history"][0]["restored_on"]):\n            reason="parking_requires_new_post_recovery_receipts"\n        elif not valid_scope(row,root_for=root_for):\n            reason="parking_scope_requires_fresh_dns_and_rdap"\n        else:\n            provenance=sources(host)\n            if not provenance:\n                reason="parking_missing_original_sources"\n        if reason:\n            holds.append({"host":host,"reason":reason})\n            continue\n        evidence=sha256(canonical(dict(cycles=receipts,scope=row["parking_scope"]))).hexdigest()\n        entry=proposal(host,"full:"+host,cycle,evidence,provenance,reason=retirement_reason(receipts))\n        proposals.append(dict(host=host,rule=entry["rule"],state_row_sha256=sha256(canonical(row)).hexdigest(),\n                              cycles=receipts,scope=row["parking_scope"],registry_entry=entry,\n                              decision="shadow_only_pending_scope_and_transaction_acceptance"))\n    return dict(proposals=proposals,holds=holds,authorization=False)\n', 'parking_transaction': '"""Typed parking operations for isolated validation and R10.9 replay.\nNo network or ref writes. Production activation remains a separate gate.\n"""\nfrom hashlib import sha256\nfrom parking_lifecycle import current_receipts, retirement_reason, valid_scope\nfrom domain_verification_state import verified_cycle, published\nfrom retired_domains import canonical, proposal\n\nKIND="parking_retirement"\n\ndef split_operations(removes):\n    parking=[]; unregistered=[]\n    for op in removes:\n        if op.get("kind")==KIND:\n            parking.append(op)\n        elif "kind" not in op and "registry_entry" not in op and "decision" not in op:\n            unregistered.append(op)\n        else:\n            raise ValueError("unrecognized or shadow-only exclusion operation")\n    return parking,unregistered\n\ndef materialize(candidate):\n    if candidate.get("decision")!="shadow_only_pending_scope_and_transaction_acceptance":\n        raise ValueError("invalid parking shadow candidate")\n    op={k:v for k,v in candidate.items() if k!="decision"}\n    op["kind"]=KIND\n    return op\n\ndef evidence_digest(cycles,scope):\n    return sha256(canonical(dict(cycles=cycles,scope=scope))).hexdigest()\n\ndef validate_operation(op,row,cycle,*,base_main=None):\n    if (set(op)!={"kind","host","rule","state_row_sha256","cycles","scope","registry_entry"}\n            or op.get("kind")!=KIND or op.get("host")!=row.get("domain")\n            or op.get("rule")!="full:"+row["domain"] or row.get("rule_type")!="full:"\n            or row.get("quarantine_status")!="ready_for_parked_exclusion"\n            or row.get("parking_shadow_only") is not True or not published(row)\n            or row.get("cycle_key")!=cycle or op["state_row_sha256"]!=sha256(canonical(row)).hexdigest()\n            or op["cycles"]!=row.get("parking_receipts") or op["scope"]!=row.get("parking_scope")\n            or not current_receipts(row,cycle,verified_cycle)\n            or not valid_scope(row)\n            or (base_main is not None and op["cycles"][-1].get("source_sha")!=base_main)):\n        raise ValueError("parking operation missing current source-bound State proof")\n    entry=op["registry_entry"]\n    expected=proposal(op["host"],op["rule"],cycle,evidence_digest(op["cycles"],op["scope"]),entry["original_sources"],reason=retirement_reason(op["cycles"]))\n    if entry!=expected:\n        raise ValueError("parking operation registry entry mismatch")\n    return entry\n', 'parking_recovery_transaction': '"""Recovery of an exact previously retired rule. Pure transaction helpers."""\nfrom hashlib import sha256\nfrom retired_domains import canonical, recovery_event\nfrom parking_recovery import consecutive, current_reasons\nfrom weekly_vpn_plan import valid_host,compacted\n\nKIND="parking_recovery"\n\ndef digest(value):\n    return sha256(canonical(value)).hexdigest()\n\ndef split_promotions(adds):\n    recovery=[];ordinary=[]\n    for op in adds:\n        if op.get("kind")==KIND:\n            recovery.append(op)\n        elif "kind" not in op and "recovery_event" not in op and "decision" not in op:\n            ordinary.append(op)\n        else:\n            raise ValueError("unrecognized promotion operation")\n    return recovery,ordinary\n\ndef materialize(candidate,state,entry):\n    if candidate.get("decision")!="shadow_only_pending_recovery_transaction":\n        raise ValueError("invalid shadow recovery")\n    h=candidate["host"]\n    row=state["domains"][h]; obs=state["recovery_observations"][h]\n    return dict(kind=KIND,host=h,rule="full:"+h,operation_id=entry["operation_id"],\n                state_row_sha256=digest(row),recovery_state_sha256=digest(obs),\n                registry_entry_sha256=digest(entry),cycles=candidate["cycles"],reasons=candidate["reasons"],\n                recovery_event=recovery_event(entry,obs["last_cycle"],digest(dict(cycles=candidate["cycles"],reasons=candidate["reasons"]))))\n\ndef validate_operation(op,state,cycle,*,base_main=None,seeds=None,traffic=None):\n    required={"kind","host","rule","operation_id","state_row_sha256","recovery_state_sha256",\n              "registry_entry_sha256","cycles","reasons","recovery_event"}\n    if not isinstance(op,dict) or set(op)!=required or op["kind"]!=KIND:\n        raise ValueError("invalid recovery operation schema")\n    h=op["host"]\n    row=state["domains"].get(h,{})\n    obs=state.get("recovery_observations",{}).get(h,{})\n    rs=op["cycles"]; reasons=op["reasons"]; event=op["recovery_event"]\n    if (not isinstance(h,str) or not valid_host(h) or compacted(h) or op["rule"]!="full:"+h\n            or row.get("quarantine_status")!="excluded" or row.get("parking_shadow_only") is not False\n            or row.get("rule_type")!="full:" or row.get("retirement_operation_id")!=op["operation_id"]\n            or op["operation_id"] in state.get("recovery_applied",{})\n            or digest(row)!=op["state_row_sha256"] or digest(obs)!=op["recovery_state_sha256"]\n            or obs.get("status")!="ready_for_recovery" or obs.get("operation_id")!=op["operation_id"]\n            or obs.get("last_cycle")!=cycle or obs.get("receipts")!=rs or len(rs)!=2 or not consecutive(h,rs)\n            or rs[-1]["cycle_key"]!=cycle or (base_main is not None and rs[-1]["source_sha"]!=base_main)\n            or not isinstance(reasons,list) or not reasons or reasons!=sorted(set(reasons))\n            or not set(reasons)<=set(rs[0]["reasons"])&set(rs[1]["reasons"])):\n        raise ValueError("missing current recovery proof")\n    if seeds is not None and traffic is not None:\n        actual=current_reasons(h,rs[0],seeds,traffic)&current_reasons(h,rs[1],seeds,traffic)\n        if set(reasons)!=actual:\n            raise ValueError("recovery relevance changed")\n    expected=dict(operation_id=op["operation_id"],restored_on=cycle,evidence_sha256=digest(dict(cycles=rs,reasons=reasons)))\n    if event!=dict(expected,recovery_id=digest(expected)):\n        raise ValueError("recovery event identity mismatch")\n    return obs\n\ndef applied_matches(state,op,commit):\n    result=state.get("recovery_applied",{}).get(op.get("operation_id"),{})\n    return (result.get("host")==op.get("host") and result.get("rule")==op.get("rule")\n            and result.get("applied_commit")==commit and result.get("recovery_event")==op.get("recovery_event")\n            and result.get("reasons")==op.get("reasons")\n            and result.get("observation",{}).get("receipts")==op.get("cycles"))\n', 'check_domain_registration': '#!/usr/bin/env python3\n"""Fail-closed registry-level checks. No exclusion from recursive NXDOMAIN alone."""\nimport sys\nimport time\nimport json\nfrom pathlib import Path\n\nfrom weekly_vpn_plan import valid_host, compacted\n\nDOMAIN_TIMEOUT=45\nBATCH_BUDGET=360\nMAX_BATCH_HOSTS=40\nPSL_BATCH_HOSTS=256\nPSL_BATCH_BYTES=96*1024\n\nfrom locked_geosite_inputs import COUNTERS\n\n\ndef registry_transport(mode, *args, raw=None):\n    from locked_geosite_inputs import native\n    fields = {"parent": ("dns",), "expiry": ("dns",), "children": ("dns",),\n              "rdap": ("rdap",), "whois": ("dns", "tcp", "whois"),\n              **dict.fromkeys(("check", "batch", "review"),\n                              ("dns", "tcp", "rdap", "whois", "cache_lookups", "cache_hits"))}[mode]\n    try:\n        report = json.loads(native("vpn-evidence", "registration", mode, *args, **({"raw": raw} if raw is not None else {})))\n    except BaseException:\n        # A killed worker cannot provide reliable partial counters. The outer\n        # deadline still propagates; telemetry never changes authorization.\n        COUNTERS.incomplete(fields)\n        raise\n    for key, count in report["counts"].items():\n        COUNTERS.add(key, count)\n    if report.get("error"):\n        raise ValueError(report["error"])\n    return report["value"]\n\n\ndef registration_psl(hosts):\n    """Resolve roots with the embedded, digest-pinned PSL through the Go CLI."""\n    hosts=list(dict.fromkeys(hosts))\n    result={}\n    if not hosts:\n        return result\n    if any(not isinstance(host,str) or not host for host in hosts):\n        raise ValueError("invalid PSL host list")\n    from locked_geosite_inputs import native\n    for offset in range(0,len(hosts),PSL_BATCH_HOSTS):\n        chunk=hosts[offset:offset+PSL_BATCH_HOSTS]\n        raw=json.dumps({"hosts":chunk},sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()\n        if len(raw)>PSL_BATCH_BYTES:\n            raise ValueError("PSL batch input too large")\n        report=json.loads(native("vpn-evidence","registration","psl",raw=raw))\n        if not isinstance(report,dict) or report.get("error"):\n            raise ValueError("native PSL lookup failed")\n        rows=report.get("value")\n        if not isinstance(rows,dict) or set(rows)!=set(chunk):\n            raise ValueError("invalid native PSL inventory")\n        for host,row in rows.items():\n            if (not isinstance(row,dict) or set(row)!={"root","shared_zone"}\n                    or (row["root"] is not None and not isinstance(row["root"],str))\n                    or type(row["shared_zone"]) is not bool):\n                raise ValueError("invalid native PSL row")\n        result.update(rows)\n    return result\n\n\ndef registrable(host):\n    if not valid_host(host) or compacted(host):\n        return None\n    return registration_psl([host])[host]["root"]\n\ndef _native_registry(mode, targets, *, budget, domain_timeout, require_registry=False):\n    request = dict(targets=[dict(host=host, root=root or "") for host, root in targets],\n                   budget=budget, domain_timeout=domain_timeout, require_registry=require_registry)\n    return registry_transport(mode, raw=json.dumps(request).encode())\n\n\ndef check(host, *, require_registry=False):\n    started=time.monotonic()\n    try:\n        root=registrable(host)\n    except Exception as exc:\n        return {"status":"inconclusive","reason":"registrable_lookup_error","error":type(exc).__name__}\n    remaining=DOMAIN_TIMEOUT-(time.monotonic()-started)\n    if remaining<=0:\n        return {"status":"inconclusive","reason":"registration_domain_deadline"}\n    if root is None:\n        return {"status":"inconclusive","reason":"no_safe_registrable_domain"}\n    return _native_registry("check", [(host, root)], budget=remaining,\n                            domain_timeout=DOMAIN_TIMEOUT, require_registry=require_registry)[host]\n\n\ndef batch(hosts, *, budget=BATCH_BUDGET, domain_timeout=DOMAIN_TIMEOUT, require_registry=False):\n    """Resolve all ICANN roots in one bounded native PSL request, then audit in Go."""\n    started=time.monotonic()\n    hosts=list(dict.fromkeys(hosts))\n    if len(hosts)>MAX_BATCH_HOSTS or not 0<budget<=BATCH_BUDGET or not 0<domain_timeout<=DOMAIN_TIMEOUT:\n        raise ValueError("invalid registration batch limits")\n    if not hosts:\n        return {}\n    try:\n        psl=registration_psl(hosts)\n    except Exception:\n        return {h:{"status":"inconclusive","reason":"icann_psl_unavailable"} for h in hosts}\n    targets=[(h, psl[h]["root"]) for h in hosts]\n    remaining=budget-(time.monotonic()-started)\n    if remaining<=0:\n        return {h:{"status":"inconclusive","reason":"batch_budget_exhausted"} for h in hosts}\n    return _native_registry("batch", targets, budget=remaining,\n                            domain_timeout=domain_timeout, require_registry=require_registry)\n\n\ndef review(hosts):\n    """Read-only expiry audit: reuse registry cache/rate limits across all nine roots."""\n    hosts=list(dict.fromkeys(hosts))\n    psl=registration_psl(hosts)\n    return _native_registry("review", [(h, psl[h]["root"]) for h in hosts],\n                            budget=135*max(1,len(hosts)), domain_timeout=DOMAIN_TIMEOUT)\n\ndef main():\n    import argparse\n    p=argparse.ArgumentParser(description=__doc__)\n    p.add_argument("domain",nargs="?")\n    p.add_argument("--batch",action="store_true",help="read newline-separated hosts from stdin or --input")\n    p.add_argument("--input",type=Path)\n    p.add_argument("--parking-scope",action="store_true",help="require independent RDAP identity even for delegated names")\n    p.add_argument("--budget",type=float,default=BATCH_BUDGET)\n    p.add_argument("--operation-metrics",action="store_true")\n    a=p.parse_args()\n    if a.batch:\n        if a.domain:\n            p.error("--batch uses stdin or --input")\n        if a.input:\n            with a.input.open(encoding="utf-8") as stream:\n                raw=stream.read(16385)\n        else:\n            raw=sys.stdin.read(16385)\n        if len(raw)>16384:\n            p.error("registration batch input too large")\n        hosts=[h.strip() for h in raw.splitlines() if h.strip()]\n        print(json.dumps(batch(hosts,budget=a.budget,require_registry=a.parking_scope),indent=2,sort_keys=True))\n    else:\n        if not a.domain or a.input:\n            p.error("a domain or --batch is required")\n        result=check(a.domain,require_registry=a.parking_scope)\n        print(json.dumps(result,indent=2))\n    if a.operation_metrics:\n        print("OPERATION_COUNTS "+json.dumps(COUNTERS.snapshot(),sort_keys=True),file=sys.stderr)\n\nif __name__=="__main__":\n    main()\n'}

_W4_CACHE = {}


def w4(name):
    import sys
    import types
    if name in _W4_CACHE:
        return _W4_CACHE[name]
    mod = types.ModuleType("_w4_" + name)
    mod.__file__ = str(Path(__file__).resolve())
    _W4_CACHE[name] = mod
    for dep in _W4_SOURCES:
        if dep != name and dep not in _W4_CACHE:
            if f"from {dep} import" in _W4_SOURCES[name] or f"import {dep}" in _W4_SOURCES[name]:
                w4(dep)
    prev = {k: sys.modules.get(k) for k in _W4_SOURCES}
    for k, m in _W4_CACHE.items():
        sys.modules[k] = m
    try:
        exec(compile(_W4_SOURCES[name], f"<w4:{name}>", "exec"), mod.__dict__)
    finally:
        for k, v in prev.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v
    return mod
