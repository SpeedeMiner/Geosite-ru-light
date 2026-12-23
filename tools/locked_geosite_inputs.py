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
        from retired_domains import read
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
    from retired_domains import read, PATH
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
