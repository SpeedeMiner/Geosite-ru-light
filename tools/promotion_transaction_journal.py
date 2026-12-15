"""R4.1: durable, immutable preparation records for promotion transactions.

This module is not yet called by the production workflow. A prepared record
is NOT authority to publish or replay. It retains exact target objects and
the already sealed derived release bundle, not downloaded source archives.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from persist_domain_verification import BOT, REF, STATE, git, remote_sha
from verify_geosite_distribution import CDN, NAME, manifest, verify_distribution

MAIN = "refs/heads/main"
PREFIX = "refs/heads/automation/promotion-transactions/"
ACTIVE = "refs/heads/automation/promotion-active"
COMPLETED = "refs/heads/automation/promotion-completed/"
RELEASE = "refs/heads/release"
ROLLING_TAG = "refs/tags/latest-optimized"
RECEIPT_DIR = "data/auto-promotion-receipts"
SEAL = "release-bundle.sha256sum"
OID = re.compile(r"[0-9a-f]{40}")
SHA = re.compile(r"[0-9a-f]{64}")
MAX_FILE = 16 * 1024 * 1024
MAX_BUNDLE = 64 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def checked(pattern, value):
    require(isinstance(value, str) and pattern.fullmatch(value), "invalid transaction identity")
    return value


def bounded_file(path, limit=MAX_FILE):
    require(not path.is_symlink() and path.is_file(), "invalid bundle file")
    require(0 < path.stat().st_size <= limit, "invalid bundle file size")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(0 < len(raw) <= limit, "invalid bundle file size")
    return raw


def blob(commit, name):
    # The tree is checked separately; never extract or execute tree contents.
    spec = commit + ":" + name
    size = int(git("cat-file", "-s", spec))
    require(0 < size <= MAX_FILE, "journal blob exceeds size limit")
    raw = subprocess.check_output(["git", "cat-file", "blob", spec], timeout=30)
    require(len(raw) == size, "journal blob size mismatch")
    return raw


def parent_is(commit, parent):
    require(git("rev-list", "--parents", "-n", "1", commit).split() == [commit, parent],
            "target commit does not descend directly from expected source")


def validate_targets(record):
    for key in ("base_main", "base_state", "target_main", "target_state"):
        checked(OID, record[key])
    for key in ("bundle_sha256", "dat_sha256", "rolling_sha256", "floor_sha256", "receipt_sha256"):
        checked(SHA, record[key])
    parent_is(record["target_main"], record["base_main"])
    parent_is(record["target_state"], record["base_state"])
    require(git("diff", "--name-only", record["base_state"], record["target_state"]) == STATE,
            "target state changes unexpected files")
    path = RECEIPT_DIR + "/" + record["base_state"] + ".json"
    require(path in git("diff", "--name-only", record["base_main"],
                       record["target_main"]).splitlines(), "missing target main receipt")
    raw = blob(record["target_main"], path)
    require(digest(raw) == record["receipt_sha256"], "promotion receipt hash mismatch")
    from domain_verification_codec import parse
    receipt = parse(raw)
    require(isinstance(receipt,dict),"invalid promotion receipt")
    for key, expected in {
        "schema_version": 1, "base_main": record["base_main"],
        "state_tip": record["base_state"], "dry_run": False,
        "validation": "full_build_and_semantic_gate_passed",
        "validated_bundle_sha256": record["bundle_sha256"],
        "validated_dat_sha256": record["dat_sha256"],
        "rolling_sha256": record["rolling_sha256"],
    }.items():
        require(type(receipt.get(key)) is type(expected) and receipt[key] == expected,
                "promotion receipt binding mismatch: " + key)
    require((receipt.get("cycle_key") or receipt.get("week_key")) == record["cycle"],
            "promotion receipt cycle mismatch")
    from domain_verification_codec import read_state
    target = read_state(blob(record["target_state"], STATE))
    from parking_recovery_transaction import KIND as RECOVERY_KIND, applied_matches
    count = 0
    for key, status in (("promotions", "promoted"), ("exclusions", "excluded")):
        for item in receipt[key]:
            row = target["domains"][item["host"]]
            if key=="promotions" and item.get("kind")==RECOVERY_KIND:
                require(record["schema_version"]==2 and applied_matches(target,item,record["target_main"]),
                        "target state does not record the exact applied recovery")
                count += 1
                continue
            require(row.get("quarantine_status") == status and
                    row.get("applied_commit") == record["target_main"],
                    "target state does not record the exact applied main")
            count += 1
    require(count > 0, "empty promotion transaction")
    if record["schema_version"]==2:
        validate_exact_transition(record,receipt,path)


def regular_blob(commit,path):
    require(re.fullmatch(r"100644 blob [0-9a-f]{40}\t"+re.escape(path),
                         git("ls-tree",commit,"--",path)),
            "unexpected transaction file type: "+path)
    return blob(commit,path)


def validate_exact_transition(record,receipt,path):
    """Reconstruct the prepared file/State transition using trusted code.

    Not a fresh VPN observation or a full DAT rebuild. Retain the original
    sealed bundle and all existing independent release validation.
    """
    from datetime import datetime, timedelta
    from domain_verification_codec import read_state
    from apply_auto_promotion import (
        LOCAL,APPROVED,UNREGISTERED,FULL_LOSSES,PROMOTE_CAP,EXCLUDE_CAP,
        apply_files,reconcile_receipts,digest as logical_digest,mutation_paths,
    )
    from parking_transaction import KIND as PARKING_KIND, mark_retired, split_operations
    from parking_recovery_transaction import KIND as RECOVERY_KIND, mark_recovered, split_promotions, validate_operation as validate_recovery_operation
    split_operations(receipt["exclusions"])
    split_promotions(receipt["promotions"])
    base,main=record["base_main"],record["target_main"]
    base_state,target_state=record["base_state"],record["target_state"]
    before_raw=regular_blob(base_state,STATE)
    after_raw=regular_blob(target_state,STATE)
    before=read_state(before_raw)
    after=read_state(after_raw)
    require(receipt.get("state_sha256")==logical_digest(before),
            "promotion source State digest mismatch")
    require(receipt.get("blocked_by_cap") is False,"promotion cap blocks transaction")
    # The original plan includes the consumed per-cycle allowance.
    usage=receipt.get("previous_cycle_usage")
    require(isinstance(usage,dict) and set(usage)=={"promotions","exclusions"}
            and all(type(v) is int and v>=0 for v in usage.values()),
            "invalid previous cycle usage")
    actual_usage=reconcile_receipts(base,before).get(record["cycle"],{"promotions":0,"exclusions":0})
    require(usage==actual_usage,"previous cycle usage mismatch")
    expected=read_state(before_raw)
    seen=set()
    for key,status,ready,cap in (
            ("promotions","promoted","ready_for_promotion",PROMOTE_CAP),
            ("exclusions","excluded","ready_for_unregistered_exclusion",EXCLUDE_CAP)):
        operations=receipt[key]
        require(isinstance(operations,list) and len(operations)+usage[key]<=cap,
                "promotion transaction cap exceeded")
        for item in operations:
            require(isinstance(item,dict),"invalid promotion operation")
            host=item["host"]
            require(isinstance(host,str) and host not in seen and host in before["domains"],
                    "duplicate or missing promotion source row")
            seen.add(host)
            row=before["domains"][host]
            if key=="promotions" and item.get("kind")==RECOVERY_KIND:
                require(record["event"]=="schedule","recovery requires scheduled evidence")
                applied=after.get("recovery_applied",{}).get(item["operation_id"],{})
                stamp=applied.get("applied_at")
                require(isinstance(stamp,str) and datetime.fromisoformat(stamp.replace("Z","+00:00")).utcoffset()==timedelta(0),"invalid recovery timestamp")
                # Recompute relevance from the immutable source policy, not
                # from copied DIRECT labels or the current checkout.
                with TemporaryDirectory(prefix="geosite-recovery-policy-") as directory:
                    policy=Path(directory)
                    seeds=set(); traffic={}
                    if "corporate_san_or_seed" in item["reasons"]:
                        from discover_corporate_domains import load_seeds
                        p=policy/"seeds.tsv";p.write_bytes(regular_blob(base,"data/corporate_discovery_seeds.tsv"))
                        seeds={h for _,h in load_seeds(p)}
                    if "direct_traffic_candidate" in item["reasons"]:
                        from augment_weekly_vpn_plan import traffic_candidates
                        p=policy/"data/auto-direct-traffic-candidates.tsv";p.parent.mkdir();p.write_bytes(regular_blob(base,str(p.relative_to(policy))))
                        traffic=traffic_candidates(policy)
                    # Check all claimed reasons against the exact saved policy.
                    # An unclaimed optional reason is not a new authorization.
                    validate_recovery_operation(item,before,record["cycle"],base_main=base,seeds=seeds,traffic=traffic)
                mark_recovered(expected,item,record["cycle"],main,stamp,base_main=base)
                continue
            parking=key=="exclusions" and item.get("kind")==PARKING_KIND
            expected_ready="ready_for_parked_exclusion" if parking else ready
            require(row["quarantine_status"]==expected_ready
                    and item.get("state_row_sha256")==logical_digest(row),
                    "promotion source row digest/status mismatch")
            kind="full:" if key=="promotions" else row["rule_type"]
            require(item.get("rule")==kind+host,"promotion operation rule mismatch")
            applied=after["domains"].get(host,{})
            stamp=applied.get("applied_at")
            require(isinstance(stamp,str),"missing applied timestamp")
            parsed=datetime.fromisoformat(stamp.replace("Z","+00:00"))
            require(parsed.utcoffset()==timedelta(0),"invalid applied timestamp")
            if parking:
                require(record["event"]=="schedule","parking transaction requires scheduled evidence")
                mark_retired(expected["domains"][host],item,record["cycle"],base_main=base)
            expected["domains"][host].update(quarantine_status=status,
                    applied_commit=main,applied_at=stamp)
    require(expected==after,"target State contains unreceipted changes")
    require(not git("ls-tree",base,"--",path),"promotion receipt already exists")
    regular_blob(main,path)
    paths=mutation_paths(receipt)
    changed=set(git("diff","--name-only",base,main).splitlines())
    require(changed<=(paths|{path}) and path in changed,
            "target main changes unexpected files")
    with TemporaryDirectory(prefix="geosite-transition-") as directory:
        root=Path(directory)
        for name in paths:
            dest=root/name
            dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_bytes(regular_blob(base,name))
        apply_files(root,receipt)
        for name in paths:
            require((root/name).read_bytes()==regular_blob(main,name),
                    "target main differs from receipted edits: "+name)


def validate_descriptor(record):
    fields = {"schema_version", "phase", "base_main", "base_state", "target_main", "target_state",
              "bundle_sha256", "dat_sha256", "rolling_sha256", "floor_sha256", "receipt_sha256",
              "cycle", "run_id", "run_attempt", "event"}
    require(isinstance(record, dict) and type(record.get("schema_version")) is int
            and record["schema_version"] in (1, 2), "invalid journal descriptor")
    if record["schema_version"] == 2:
        fields.add("release_baseline")
    require(set(record) == fields and record["phase"] == "PREPARED", "invalid journal descriptor")
    if record["schema_version"] == 2:
        validate_baseline(record["release_baseline"], record["rolling_sha256"])
    from datetime import date
    require(date.fromisoformat(record["cycle"]).isoformat() == record["cycle"], "invalid cycle")
    for key in ("run_id", "run_attempt"):
        checked(re.compile(r"[1-9][0-9]*"), record[key])
    require(record["event"] in ("schedule", "workflow_dispatch"), "invalid journal event")
    validate_targets(record)


def bundle_bytes(directory, record):
    seal = bounded_file(directory / SEAL)
    entries = manifest(directory / SEAL, record["bundle_sha256"])
    require(digest(seal) == record["bundle_sha256"], "bundle seal changed")
    require(set(p.name for p in directory.iterdir()) == set(entries) | {SEAL},
            "unexpected bundle file set")
    result = {SEAL: seal}
    total = len(seal)
    for name, expected in entries.items():
        raw = bounded_file(directory / name)
        total += len(raw)
        require(total <= MAX_BUNDLE and digest(raw) == expected, "bundle file hash or size mismatch")
        result[name] = raw
    require(digest(result["geosite_RU.dat"]) == record["dat_sha256"], "DAT hash mismatch")
    require(result["geosite_RU.dat.sha256sum"] ==
            (record["dat_sha256"] + "  geosite_RU.dat\n").encode("ascii"), "DAT checksum mismatch")
    return result


def identity(record):
    return digest(canonical(record))


def read_record(commit, transaction_id):
    checked(OID, commit)
    checked(SHA, transaction_id)
    raw = blob(commit, "transaction.json")
    record = json.loads(raw)
    require(canonical(record) == raw and identity(record) == transaction_id,
            "journal descriptor identity mismatch")
    validate_descriptor(record)
    require(git("rev-list", "--parents", "-n", "1", commit).split() ==
            [commit, record["target_main"], record["target_state"]], "journal parent mismatch")
    # Reconstitute the exact bounded bundle in an isolated directory; no code
    # from the journal or state branch is executed.
    with TemporaryDirectory(prefix="promotion-journal-read-") as tmp:
        directory = Path(tmp)
        (directory / SEAL).write_bytes(blob(commit, "bundle/" + SEAL))
        entries = manifest(directory / SEAL, record["bundle_sha256"])
        paths = {"transaction.json"} | {"bundle/" + n for n in set(entries) | {SEAL}}
        tree = git("ls-tree", "-r", commit).splitlines()
        seen = set()
        for row in tree:
            meta, path = row.split("\t", 1)
            require(re.fullmatch(r"100644 blob [0-9a-f]{40}", meta)
                    and path in paths and path not in seen, "unexpected journal tree")
            seen.add(path)
        require(seen == paths, "incomplete journal tree")
        total = (directory / SEAL).stat().st_size
        for name in entries:
            raw_asset = blob(commit, "bundle/" + name)
            total += len(raw_asset)
            require(total <= MAX_BUNDLE, "journal exceeds bundle budget")
            (directory / name).write_bytes(raw_asset)
        bundle_bytes(directory, record)
    return record


def observe(record, get_ref=remote_sha):
    """Classify exact refs; delivery is never inferred from refs alone."""
    pair = (get_ref(MAIN), get_ref(REF))
    if pair == (record["base_main"], record["base_state"]):
        return "PREPARED"
    if pair == (record["target_main"], record["base_state"]):
        return "MAIN_COMMITTED"
    if pair == (record["target_main"], record["target_state"]):
        return "BOTH_COMMITTED_UNVERIFIED"
    return "REF_CONFLICT"


def fetch_record(transaction_id):
    ref = PREFIX + checked(SHA, transaction_id)
    commit = remote_sha(ref)
    require(commit is not None, "transaction journal missing")
    git("fetch", "--no-tags", "origin", ref, remote=True)
    require(remote_sha(ref) == commit, "journal ref moved during fetch")
    return commit, read_record(commit, transaction_id)


def persist_prepared(record, bundle, *, activate=False):
    """Store and confirm an immutable PREPARED journal before any ref writes.

    Intended for the future guarded orchestrator. No automatic recovery.
    """
    require(os.environ.get("GITHUB_REF") == MAIN and
            record["event"] in ("schedule", "workflow_dispatch") and
            all(record[key] == os.environ.get(env) for key, env in (
                ("base_main", "GITHUB_SHA"), ("event", "GITHUB_EVENT_NAME"),
                ("run_id", "GITHUB_RUN_ID"), ("run_attempt", "GITHUB_RUN_ATTEMPT"))),
            "journal write requires trusted current main invocation")
    validate_descriptor(record)
    assets = bundle_bytes(bundle, record)
    tx = identity(record)
    ref = PREFIX + tx
    existing = remote_sha(ref)
    if existing is not None:
        commit, saved = fetch_record(tx)
        require(saved == record, "conflicting journal record")
        if activate:
            require(remote_sha(ACTIVE) == commit and observe(record) == "PREPARED",
                    "existing journal is not the active prepared transaction")
        return tx, commit
    if activate:
        require_idle()
    require(observe(record) == "PREPARED", "source refs moved before journaling")
    with TemporaryDirectory(prefix="promotion-journal-index-") as tmp:
        root = Path(tmp)
        env = dict(os.environ, GIT_INDEX_FILE=str(root / "index"),
                   GIT_AUTHOR_NAME="github-actions[bot]", GIT_AUTHOR_EMAIL=BOT,
                   GIT_COMMITTER_NAME="github-actions[bot]", GIT_COMMITTER_EMAIL=BOT)
        git("read-tree", "--empty", env=env)
        for name, raw in [("transaction.json", canonical(record))] + [
                ("bundle/" + n, data) for n, data in sorted(assets.items())]:
            file = root / "blob"
            file.write_bytes(raw)
            oid = git("hash-object", "-w", "--no-filters", str(file), env=env)
            git("update-index", "--add", "--cacheinfo", "100644," + oid + "," + name, env=env)
        tree = git("write-tree", env=env)
        commit = git("commit-tree", tree, "-p", record["target_main"],
                     "-p", record["target_state"], "-m", "prepare promotion " + tx, env=env)
    require(read_record(commit, tx) == record, "local journal verification failed")
    require(observe(record) == "PREPARED", "source refs moved before journal push")
    if record["schema_version"] == 2:
        require(capture_baseline(record["rolling_sha256"]) == record["release_baseline"],
                "release changed before journal push")
    # Create-only CAS. Never replace a pre-existing transaction branch.
    if activate:
        # Atomic create-only pair: no active ref without a journal, and no
        # new activated journal without the singleton active ref.
        git("push", "--atomic", "--force-with-lease=" + ref + ":",
            "--force-with-lease=" + ACTIVE + ":", "origin",
            commit + ":" + ref, commit + ":" + ACTIVE, remote=True)
    else:
        git("push", "--force-with-lease=" + ref + ":", "origin", commit + ":" + ref, remote=True)
    confirmed, saved = fetch_record(tx)
    require(confirmed == commit and saved == record, "journal push not confirmed")
    if activate:
        require(remote_sha(ACTIVE) == commit, "active journal push not confirmed")
    return tx, commit


def require_idle(get_ref=remote_sha):
    """Fail closed on any active journal, including a malformed one."""
    require(get_ref(ACTIVE) is None,
            "unfinished promotion transaction; production writes blocked")


def read_active():
    """Read the singleton active pointer, verifying immutable journal identity."""
    commit = remote_sha(ACTIVE)
    require(commit is not None, "no active promotion transaction")
    git("fetch", "--no-tags", "origin", ACTIVE, remote=True)
    require(remote_sha(ACTIVE) == commit, "active journal moved during fetch")
    record = json.loads(blob(commit, "transaction.json"))
    tx = identity(record)
    require(remote_sha(PREFIX + tx) == commit, "active journal has no matching immutable record")
    verified = read_record(commit, tx)
    require(remote_sha(ACTIVE) == commit, "active journal moved during verification")
    return tx, commit, verified


def apply_active(transaction_id):
    """Commit both prepared refs atomically, never fall back to sequential pushes.

    This does not publish, clear the lock, or resume a partially applied
    transaction. The caller must hold the common serialized production lane.
    """
    checked(SHA, transaction_id)
    tx, commit, record = read_active()
    require(tx == transaction_id, "another promotion transaction is active")
    require(os.environ.get("GITHUB_REF") == MAIN and
            all(record[key] == os.environ.get(env) for key, env in (
                ("base_main", "GITHUB_SHA"), ("event", "GITHUB_EVENT_NAME"),
                ("run_id", "GITHUB_RUN_ID"), ("run_attempt", "GITHUB_RUN_ATTEMPT"))),
            "apply requires the exact trusted initiating run")
    return commit_prepared(commit, record)


def commit_prepared(commit, record):
    """Internal exact-ref CAS; caller must authorize and validate the journal."""
    require(observe(record) == "PREPARED", "production refs no longer match prepared transaction")
    require(remote_sha(ACTIVE) == commit, "active journal changed before apply")
    # Targets have already been proven direct descendants. Leases prevent
    # updating from a changed base; atomic support is mandatory.
    git("push", "--atomic", "--force-with-lease=" + MAIN + ":" + record["base_main"],
        "--force-with-lease=" + REF + ":" + record["base_state"], "origin",
        record["target_main"] + ":" + MAIN, record["target_state"] + ":" + REF,
        remote=True)
    require(observe(record) == "BOTH_COMMITTED_UNVERIFIED"
            and remote_sha(ACTIVE) == commit, "atomic promotion not confirmed")
    return record["target_main"], record["target_state"]



def recovery_context(tx, record, env, *, prepared=False):
    """Exclusive main recovery, manual or scheduled; never spoof CI identity."""
    if env.get("GEOSITE_RECOVERY_MODE") != "true":
        return False
    event_name=env.get("GITHUB_EVENT_NAME")
    require(env.get("GITHUB_REF") == MAIN and event_name in ("workflow_dispatch","schedule")
            and env.get("GITHUB_SHA") == record["base_main" if prepared else "target_main"]
            and record.get("schema_version") == 2, "recovery requires exact main dispatch or schedule and v2 journal")
    checked(re.compile(r"[1-9][0-9]*"), env.get("GITHUB_RUN_ID"))
    checked(re.compile(r"[1-9][0-9]*"), env.get("GITHUB_RUN_ATTEMPT"))
    event = json.loads(bounded_file(Path(env["GITHUB_EVENT_PATH"])).decode("utf-8"))
    require(isinstance(event,dict),"invalid recovery event")
    if event_name=="schedule":
        require(env.get("GEOSITE_SCHEDULE_RECOVERY")=="true"
                and env.get("RECOVERY_TRANSACTION_ID")==tx
                and isinstance(event.get("schedule"),str) and bool(event["schedule"])
                and not event.get("inputs"),"exclusive scheduled recovery required")
    else:
        inputs = event.get("inputs", {})
        # Reject a legacy conflicting publish-only flag even though the workflow no longer offers it.
        require(isinstance(inputs, dict) and inputs.get("recovery_transaction") == tx and
                all(inputs.get(k, "false") in (False, "false") for k in
                    ("full_weekly_run", "promotion_publish_only")),
                "explicit exclusive recovery dispatch required")
    return True


def authorize_publication(bundle, env=None):
    """Normal publishers must be idle; active publishers must match all pins."""
    env = os.environ if env is None else env
    tx = env.get("GEOSITE_PROMOTION_TRANSACTION")
    if tx is None:
        require(env.get("GEOSITE_RECOVERY_MODE") != "true", "recovery requires transaction ID")
        require_idle()
        return None
    checked(SHA, tx)
    active_tx, commit, record = read_active()
    require(active_tx == tx and env.get("GITHUB_REF") == MAIN
            and env.get("GEOSITE_ROLLING_ONLY") == "true"
            and all(env.get(k) == record[v] for k, v in (
                ("GITHUB_SHA", "target_main"), ("BUNDLE_SHA", "bundle_sha256"),
                ("CANDIDATE_SHA", "dat_sha256"), ("ROLLING_SHA", "rolling_sha256"))),
            "publication identity mismatch")
    recovering = recovery_context(tx, record, env)
    if not recovering:
        require(all(env.get(k) == record[v] for k, v in (
            ("GITHUB_EVENT_NAME", "event"), ("GITHUB_RUN_ID", "run_id"),
            ("GITHUB_RUN_ATTEMPT", "run_attempt"))), "publication identity mismatch")
    require(observe(record) == "BOTH_COMMITTED_UNVERIFIED",
            "publication requires both exact target refs")
    bundle_bytes(bundle, record)
    require(remote_sha(ACTIVE) == commit, "active journal changed")
    return tx, commit, record


def delivery_snapshot(record, bundle, repo):
    """Bind the delivery check to exact rolling metadata, tag and raw tree."""
    require(isinstance(repo, str) and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo),
            "invalid repository")
    require(remote_sha(ROLLING_TAG) == record["target_main"], "rolling tag mismatch")
    raw_commit = remote_sha(RELEASE)
    checked(OID, raw_commit)
    entries = manifest(bundle / SEAL, record["bundle_sha256"])
    latest = json.loads(subprocess.check_output(
        ["gh", "api", "repos/" + repo + "/releases/latest"], text=True, timeout=30))
    require(latest.get("tag_name") == "latest-optimized" and latest.get("draft") is False
            and latest.get("prerelease") is False and type(latest.get("id")) is int
            and latest["id"] > 0 and
            "- Source commit: [" + chr(96) + record["target_main"] + chr(96) + "]" in latest.get("body", "")
            and "- DAT SHA-256: " + chr(96) + record["dat_sha256"] + chr(96) in latest.get("body", ""),
            "rolling metadata mismatch")
    assets = latest["assets"]
    require(isinstance(assets, list) and len(assets) == len(entries), "rolling asset set mismatch")
    require({item["name"]: item["digest"] for item in assets} ==
            {name: "sha256:" + sha for name, sha in entries.items()}, "rolling asset digest mismatch")
    git("fetch", "--no-tags", "origin", RELEASE, remote=True)
    require(remote_sha(RELEASE) == raw_commit, "release branch moved")
    raw_entries = {name: sha for name, sha in entries.items() if CDN.fullmatch(name)}
    tree = git("ls-tree", "-r", raw_commit).splitlines()
    seen = set()
    for row in tree:
        meta, name = row.split("\t", 1)
        require(re.fullmatch(r"100644 blob [0-9a-f]{40}", meta)
                and name in raw_entries and name not in seen, "unexpected release tree")
        require(digest(blob(raw_commit, name)) == raw_entries[name], "raw asset hash mismatch")
        seen.add(name)
    require(seen == set(raw_entries), "incomplete release tree")
    return {"release_id": latest["id"], "release_commit": raw_commit,
            "tag_commit": record["target_main"]}


def complete_active(transaction_id, bundle):
    """Independently verify all channels; persist receipt and release lock atomically.

    Only the original trusted invocation may complete in this phase. A failed
    check leaves ACTIVE and the immutable journal intact for future recovery.
    """
    tx, commit, record = read_active()
    require(tx == transaction_id, "completion transaction identity mismatch")
    recovering = recovery_context(tx, record, os.environ)
    if not recovering:
        require(os.environ.get("GITHUB_SHA") == record["base_main"],
                "completion requires the initiating run")
    env = dict(os.environ, GITHUB_SHA=record["target_main"],
               GEOSITE_PROMOTION_TRANSACTION=tx, GEOSITE_ROLLING_ONLY="true",
               BUNDLE_SHA=record["bundle_sha256"], CANDIDATE_SHA=record["dat_sha256"],
               ROLLING_SHA=record["rolling_sha256"])
    require(authorize_publication(bundle, env) == (tx, commit, record), "completion identity changed")
    repo = os.environ["GITHUB_REPOSITORY"]
    before = delivery_snapshot(record, bundle, repo)
    if record["schema_version"] == 2:
        require(before["release_id"] == record["release_baseline"]["release_id"], "completion release ID changed")
    # Only an authorized, origin-verified v2 promotion has a pinned prior
    # inventory for proactive repair. Recovery retains its existing ability
    # to repair any independently failed sealed CDN URL.
    proactive_repair = record["schema_version"] == 2 and not recovering
    counts = verify_distribution(
        bundle / SEAL, record["bundle_sha256"], repo, os.environ["GITHUB_STEP_SUMMARY"],
        repair_cdn=recovering or proactive_repair,
        repair_baseline=record["release_baseline"]["assets"] if proactive_repair else None)
    require(counts == {"release": 43, "cdn": 38}, "incomplete delivery verification")
    require(delivery_snapshot(record, bundle, repo) == before, "delivery refs or metadata changed")
    require(authorize_publication(bundle, env) == (tx, commit, record), "completion identity changed")
    completion = dict(schema_version=1, phase="VERIFIED", transaction_id=tx,
                      journal_commit=commit, target_main=record["target_main"],
                      target_state=record["target_state"], bundle_sha256=record["bundle_sha256"],
                      dat_sha256=record["dat_sha256"], run_id=record["run_id"],
                      run_attempt=record["run_attempt"], downloads=counts, **before)
    if recovering:
        completion.update(recovery_run_id=os.environ["GITHUB_RUN_ID"],
                          recovery_run_attempt=os.environ["GITHUB_RUN_ATTEMPT"])
    raw = canonical(completion)
    ref = COMPLETED + tx
    require(remote_sha(ref) is None, "completion marker already exists")
    with TemporaryDirectory(prefix="promotion-completion-index-") as tmp:
        index_env = dict(os.environ, GIT_INDEX_FILE=str(Path(tmp) / "index"),
                         GIT_AUTHOR_NAME="github-actions[bot]", GIT_AUTHOR_EMAIL=BOT,
                         GIT_COMMITTER_NAME="github-actions[bot]", GIT_COMMITTER_EMAIL=BOT)
        git("read-tree", "--empty", env=index_env)
        oid = git("hash-object", "-w", "--stdin", input_text=raw.decode("ascii"), env=index_env)
        git("update-index", "--add", "--cacheinfo", "100644," + oid + ",delivery.json", env=index_env)
        tree = git("write-tree", env=index_env)
        done = git("commit-tree", tree, "-p", commit, "-m", "verify promotion " + tx, env=index_env)
    require(blob(done, "delivery.json") == raw, "completion bytes changed")
    require(observe(record) == "BOTH_COMMITTED_UNVERIFIED"
            and remote_sha(ACTIVE) == commit and remote_sha(RELEASE) == before["release_commit"]
            and remote_sha(ROLLING_TAG) == before["tag_commit"], "refs changed before completion")
    git("push", "--atomic", "--force-with-lease=" + ref + ":",
        "--force-with-lease=" + ACTIVE + ":" + commit, "origin",
        done + ":" + ref, ":" + ACTIVE, remote=True)
    require(remote_sha(ref) == done and remote_sha(ACTIVE) is None, "completion not confirmed")
    return done



def validate_baseline(baseline, rolling_sha):
    require(isinstance(baseline, dict) and set(baseline) ==
            {"release_id", "tag_commit", "release_commit", "assets"},
            "invalid release baseline")
    require(type(baseline["release_id"]) is int and baseline["release_id"] > 0,
            "invalid release identity")
    checked(OID, baseline["tag_commit"])
    checked(OID, baseline["release_commit"])
    assets = baseline["assets"]
    require(isinstance(assets, dict) and 5 <= len(assets) <= 128 and all(
        isinstance(n, str) and NAME.fullmatch(n) and isinstance(h, str) and SHA.fullmatch(h)
        for n, h in assets.items()), "invalid baseline assets")
    require(assets.get("geosite_RU.dat") == rolling_sha, "baseline DAT differs from rolling anchor")
    require({"geosite_RU.dat.sha256sum", "geosite_RU_categories.txt",
             "geosite_RU_hydra_appended_categories.txt", "geosite_RU_new_sources.txt"} <= set(assets),
            "baseline core assets missing")


def release_metadata(repo):
    require(isinstance(repo, str) and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo),
            "invalid repository")
    data = json.loads(subprocess.check_output(
        ["gh", "api", "repos/" + repo + "/releases/tags/latest-optimized"], text=True, timeout=30))
    require(data.get("tag_name") == "latest-optimized" and data.get("draft") is False
            and data.get("prerelease") is False and type(data.get("id")) is int
            and data["id"] > 0, "invalid rolling release metadata")
    return data


def asset_map(metadata):
    rows = metadata["assets"]
    require(isinstance(rows, list) and len(rows) <= 128, "invalid rolling asset list")
    result = {}
    for row in rows:
        name, value = row["name"], row["digest"]
        require(isinstance(name, str) and NAME.fullmatch(name) and name not in result,
                "unknown or duplicate rolling asset")
        require(isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value),
                "unverified rolling asset digest")
        result[name] = value[7:]
    return result


def raw_tree_matches(commit, entries):
    expected = {n: h for n, h in entries.items() if CDN.fullmatch(n)}
    seen = set()
    for row in git("ls-tree", "-r", commit).splitlines():
        meta, name = row.split("\t", 1)
        require(re.fullmatch(r"100644 blob [0-9a-f]{40}", meta)
                and name in expected and name not in seen, "unexpected raw tree")
        require(digest(blob(commit, name)) == expected[name], "raw asset differs from expected bundle")
        seen.add(name)
    require(seen == set(expected), "incomplete raw tree")


def capture_baseline(rolling_sha, repo=None):
    """Pin the entire pre-promotion delivery state, not only its DAT."""
    repo = os.environ["GITHUB_REPOSITORY"] if repo is None else repo
    tag, raw = remote_sha(ROLLING_TAG), remote_sha(RELEASE)
    checked(OID, tag)
    checked(OID, raw)
    metadata = release_metadata(repo)
    baseline = dict(release_id=metadata["id"], tag_commit=tag, release_commit=raw,
                    assets=asset_map(metadata))
    validate_baseline(baseline, rolling_sha)
    git("fetch", "--no-tags", "origin", RELEASE, remote=True)
    raw_tree_matches(raw, baseline["assets"])
    latest = release_metadata(repo)
    require(remote_sha(ROLLING_TAG) == tag and remote_sha(RELEASE) == raw
            and latest["id"] == baseline["release_id"] and asset_map(latest) == baseline["assets"],
            "rolling baseline changed during capture")
    return baseline


def restore_bundle(commit, transaction_id, destination):
    """Restore exact journal bytes without checking out or executing its tree."""
    record = read_record(commit, transaction_id)
    require(not destination.exists() and not destination.is_symlink(),
            "recovery destination already exists")
    # Temporary sibling directory ensures a failed restore never leaves a
    # partially restored destination. Destination belongs to this invocation.
    from tempfile import TemporaryDirectory
    with TemporaryDirectory(prefix="recovery-bundle-", dir=destination.parent) as tmp:
        stage = Path(tmp) / "bundle"
        stage.mkdir()
        (stage / SEAL).write_bytes(blob(commit, "bundle/" + SEAL))
        entries = manifest(stage / SEAL, record["bundle_sha256"])
        for name in entries:
            (stage / name).write_bytes(blob(commit, "bundle/" + name))
        bundle_bytes(stage, record)
        require(not destination.exists() and not destination.is_symlink(),
                "recovery destination changed")
        stage.rename(destination)
    return record


def classify_release(record, candidate, metadata, tag, raw):
    """Read-only admission for old/new/missing assets; refuse third versions.

    Missing names can be repaired later only in an authenticated recovery lane.
    Assets with null digests (e.g. interrupted starter uploads) are NOT treated
    as missing. A trusted operator must reconcile those separately.
    """
    require(record.get("schema_version") == 2, "recovery requires pinned release baseline")
    baseline = record["release_baseline"]
    validate_baseline(baseline, record["rolling_sha256"])
    require(metadata.get("id") == baseline["release_id"] and type(metadata.get("id")) is int,
            "rolling release ID changed")
    require(tag in (baseline["tag_commit"], record["target_main"]), "rolling tag conflict")
    checked(OID, raw)
    actual = asset_map(metadata)
    old = baseline["assets"]
    require(candidate.get("geosite_RU.dat") == record["dat_sha256"], "candidate DAT mismatch")
    for name, sha in actual.items():
        require(sha == old.get(name) or sha == candidate.get(name),
                "third-version or unexpected rolling asset: " + name)
    # Current publisher updates the release branch once before uploading any
    # assets. A changed raw ref must be the direct descendant containing the
    # complete exact candidate runtime files, not an arbitrary descendant.
    if raw != baseline["release_commit"]:
        parent_is(raw, baseline["release_commit"])
        raw_tree_matches(raw, candidate)
    else:
        raw_tree_matches(raw, old)
    missing = sorted(set(candidate) - set(actual))
    replace = sorted(n for n, sha in candidate.items() if n in actual and actual[n] != sha)
    obsolete = sorted(set(actual) - set(candidate))
    require(all(CDN.fullmatch(n) and n.endswith((".srs", ".mrs")) for n in obsolete),
            "unexpected obsolete non-ruleset asset")
    return dict(missing=missing, replace=replace, obsolete=obsolete,
                dat_missing="geosite_RU.dat" in missing,
                release_id=baseline["release_id"], tag_commit=tag, release_commit=raw)


def recovery_preflight(transaction_id, destination):
    """Read-only restoration/diagnosis of a committed active transaction."""
    tx, commit, record = read_active()
    require(tx == transaction_id and record.get("schema_version") == 2,
            "active transaction identity or baseline mismatch")
    require(observe(record) == "BOTH_COMMITTED_UNVERIFIED", "production refs conflict or not committed")
    restore_bundle(commit, tx, destination)
    candidate = manifest(destination / SEAL, record["bundle_sha256"])
    repo = os.environ["GITHUB_REPOSITORY"]
    tag, raw = remote_sha(ROLLING_TAG), remote_sha(RELEASE)
    checked(OID, raw)
    git("fetch", "--no-tags", "origin", RELEASE, remote=True)
    metadata = release_metadata(repo)
    result = classify_release(record, candidate, metadata, tag, raw)
    current = release_metadata(repo)
    require(remote_sha(ACTIVE) == commit and observe(record) == "BOTH_COMMITTED_UNVERIFIED"
            and remote_sha(ROLLING_TAG) == tag and remote_sha(RELEASE) == raw
            and current["id"] == metadata["id"] and asset_map(current) == asset_map(metadata),
            "remote state changed during recovery preflight")
    return dict(transaction_id=tx, journal_commit=commit, bundle_sha256=record["bundle_sha256"], **result)



def origin_ready(record, candidate, metadata, snapshot):
    """True only for an already delivered exact origin, not CDN convergence."""
    if any(snapshot[key] for key in ("missing", "replace", "obsolete")):
        return False
    if snapshot["tag_commit"] != record["target_main"]:
        return False
    baseline = record["release_baseline"]
    if snapshot["release_commit"] == baseline["release_commit"]:
        # classify_release verified the old tree in this case, not the new one.
        runtime = lambda entries: {n: h for n, h in entries.items() if CDN.fullmatch(n)}
        if runtime(baseline["assets"]) != runtime(candidate):
            return False
    body = metadata.get("body") or ""
    return ("- Source commit: [" + chr(96) + record["target_main"] + chr(96) + "]" in body
            and "- DAT SHA-256: " + chr(96) + record["dat_sha256"] + chr(96) in body)


def recovery_check(bundle, metadata_path=None, env=None):
    """Recheck the actual release snapshot used by the publisher."""
    env = os.environ if env is None else env
    authorized = authorize_publication(bundle, env)
    require(authorized is not None, "recovery requires active transaction")
    tx, commit, record = authorized
    require(recovery_context(tx, record, env), "recovery dispatch required")
    candidate = manifest(bundle / SEAL, record["bundle_sha256"])
    repo = env["GITHUB_REPOSITORY"]
    metadata = release_metadata(repo)
    if metadata_path is not None:
        supplied = json.loads(bounded_file(metadata_path).decode("utf-8"))
        require(supplied.get("id") == metadata["id"] and asset_map(supplied) == asset_map(metadata),
                "publisher release snapshot changed")
    tag, raw = remote_sha(ROLLING_TAG), remote_sha(RELEASE)
    checked(OID, raw)
    git("fetch", "--no-tags", "origin", RELEASE, remote=True)
    result = classify_release(record, candidate, metadata, tag, raw)
    current = release_metadata(repo)
    require(remote_sha(ACTIVE) == commit and observe(record) == "BOTH_COMMITTED_UNVERIFIED"
            and remote_sha(ROLLING_TAG) == tag and remote_sha(RELEASE) == raw
            and current["id"] == metadata["id"] and asset_map(current) == asset_map(metadata)
            and current.get("body") == metadata.get("body"),
            "remote state changed during recovery check")
    return dict(result, origin_ready=origin_ready(record, candidate, current, result))


def resume_prepared(tx, commit, record):
    """Apply already validated commits; a new main dispatch is needed to deliver."""
    require(recovery_context(tx, record, os.environ, prepared=True),
            "explicit prepared recovery dispatch required")
    require(remote_sha(COMPLETED + tx) is None, "completion marker already exists")
    require(observe(record) == "PREPARED", "prepared refs changed")
    baseline = capture_baseline(record["rolling_sha256"])
    require(baseline == record["release_baseline"], "release baseline changed before prepared recovery")
    require(read_active() == (tx, commit, record), "active journal changed")
    require(capture_baseline(record["rolling_sha256"]) == baseline, "release baseline changed")
    return commit_prepared(commit, record)


def completed_record(transaction_id):
    """Verify a durable completion receipt, without claiming current delivery."""
    tx = checked(SHA, transaction_id)
    require(remote_sha(ACTIVE) is None, "an active promotion exists")
    commit, record = fetch_record(tx)
    ref = COMPLETED + tx
    done = remote_sha(ref)
    checked(OID, done)
    git("fetch", "--no-tags", "origin", ref, remote=True)
    require(remote_sha(ref) == done, "completion ref moved")
    parent_is(done, commit)
    require(git("ls-tree", "-r", done) ==
            "100644 blob " + git("rev-parse", done + ":delivery.json") + "\tdelivery.json",
            "invalid completion tree")
    raw = blob(done, "delivery.json")
    proof = json.loads(raw)
    require(isinstance(proof, dict) and canonical(proof) == raw, "invalid completion bytes")
    expected = dict(schema_version=1, phase="VERIFIED", transaction_id=tx,
                    journal_commit=commit, target_main=record["target_main"],
                    target_state=record["target_state"], bundle_sha256=record["bundle_sha256"],
                    dat_sha256=record["dat_sha256"], run_id=record["run_id"],
                    run_attempt=record["run_attempt"], downloads={"release":43,"cdn":38},
                    tag_commit=record["target_main"])
    optional = {"recovery_run_id", "recovery_run_attempt"}
    required = set(expected) | {"release_id", "release_commit"}
    require(set(proof) in (required, required | optional), "invalid completion fields")
    require(all(type(proof[k]) is type(v) and proof[k] == v for k,v in expected.items())
            and all(type(v) is int for v in proof["downloads"].values()),
            "completion identity mismatch")
    require(type(proof["release_id"]) is int and proof["release_id"] > 0,
            "invalid completion release ID")
    checked(OID, proof["release_commit"])
    if record["schema_version"] == 2:
        require(proof["release_id"] == record["release_baseline"]["release_id"],
                "completion release ID mismatch")
    if optional <= set(proof):
        for key in optional:
            checked(re.compile(r"[1-9][0-9]*"), proof[key])
    require(remote_sha(ref) == done and remote_sha(PREFIX + tx) == commit
            and remote_sha(ACTIVE) is None, "completion refs changed")
    return done, record, proof


def confirm_completed(transaction_id):
    """Read-only acknowledgment recovery for exact current committed main."""
    done, record, proof = completed_record(transaction_id)
    require(recovery_context(transaction_id, record, os.environ),
            "explicit recovery dispatch required")
    require(observe(record) == "BOTH_COMMITTED_UNVERIFIED",
            "completed transaction is historical; current refs differ")
    with TemporaryDirectory(prefix="promotion-completed-check-") as tmp:
        bundle = Path(tmp) / "bundle"
        restore_bundle(proof["journal_commit"], transaction_id, bundle)
        repo = os.environ["GITHUB_REPOSITORY"]
        expected = {k: proof[k] for k in ("release_id", "release_commit", "tag_commit")}
        require(delivery_snapshot(record, bundle, repo) == expected,
                "completed delivery snapshot changed")
        require(verify_distribution(bundle / SEAL, record["bundle_sha256"], repo,
                                    os.environ["GITHUB_STEP_SUMMARY"]) == {"release":43,"cdn":38},
                "incomplete delivery verification")
        require(delivery_snapshot(record, bundle, repo) == expected
                and observe(record) == "BOTH_COMMITTED_UNVERIFIED"
                and completed_record(transaction_id) == (done, record, proof),
                "completed delivery changed during verification")
    print("RECOVERY already verified " + transaction_id + " completion=" + done)
    return done


def resume_delivery(tx, bundle, root, env):
    """Do not rewrite an already exact origin while a mutable CDN URL is stale."""
    snapshot = recovery_check(bundle, env=env)
    if snapshot["origin_ready"]:
        print("RECOVERY origin already matches; skip publisher, verify delivery again", flush=True)
    else:
        subprocess.run(["bash", "tools/publish_geosite_release.sh", str(bundle)],
                       cwd=root, env=env, check=True, timeout=900)
        require(recovery_check(bundle, env=env)["origin_ready"], "recovery origin not ready")
    # complete_active independently checks actual latest release, raw bytes,
    # tag, all 43+38 downloads and unchanged refs. Any mismatch retains ACTIVE.
    return complete_active(tx, bundle)


def recover_active(transaction_id):
    """Resume exact active transaction, or reverify durable completion."""
    checked(SHA, transaction_id)
    if remote_sha(ACTIVE) is None:
        return confirm_completed(transaction_id)
    tx, commit, record = read_active()
    require(tx == transaction_id, "active transaction identity mismatch")
    phase = observe(record)
    root = Path(__file__).resolve().parent.parent
    if phase == "PREPARED":
        require(Path.cwd() == root and git("rev-parse", "HEAD") == record["base_main"],
                "prepared recovery requires exact base main checkout")
        resume_prepared(tx, commit, record)
        print("RECOVERY refs committed; delivery pending. Next recovery at exact target main.")
        return None
    require(recovery_context(tx, record, os.environ),
            "explicit recovery dispatch required")
    require(phase == "BOTH_COMMITTED_UNVERIFIED",
            "recovery requires both target refs; manual reconciliation required")
    require(remote_sha(COMPLETED + tx) is None, "completion marker already exists")
    root = Path(__file__).resolve().parent.parent
    require(Path.cwd() == root and git("rev-parse", "HEAD") == record["target_main"],
            "recovery must execute from the exact target main checkout")
    env = dict(os.environ, GEOSITE_PROMOTION_TRANSACTION=tx, GEOSITE_ROLLING_ONLY="true",
               BUNDLE_SHA=record["bundle_sha256"], CANDIDATE_SHA=record["dat_sha256"],
               ROLLING_SHA=record["rolling_sha256"])
    with TemporaryDirectory(prefix="promotion-recovery-") as tmp:
        bundle = Path(tmp) / "bundle"
        restore_bundle(commit, tx, bundle)
        done = resume_delivery(tx, bundle, root, env)
    print("RECOVERY verified " + tx + " completion=" + done)
    return done


def recover_scheduled():
    """One bounded action for the current scheduled main invocation.

    Never start a normal build in the same run that recovered a transaction,
    even if delivery completed. A PREPARED transaction advances only its
    prepared refs; the next scheduled invocation starts at target main.
    """
    env=os.environ
    require(env.get("GITHUB_EVENT_NAME")=="schedule" and env.get("GITHUB_REF")==MAIN
            and env.get("GEOSITE_RECOVERY_MODE")=="true"
            and env.get("GEOSITE_SCHEDULE_RECOVERY")=="true"
            and not env.get("RECOVERY_TRANSACTION_ID"),"scheduled main recovery lane required")
    checked(re.compile(r"[1-9][0-9]*"),env.get("GITHUB_RUN_ID"))
    checked(re.compile(r"[1-9][0-9]*"),env.get("GITHUB_RUN_ATTEMPT"))
    event=json.loads(bounded_file(Path(env["GITHUB_EVENT_PATH"])).decode("utf-8"))
    require(isinstance(event,dict) and isinstance(event.get("schedule"),str)
            and bool(event["schedule"]) and not event.get("inputs"),"invalid schedule event")
    base=checked(OID,env.get("GITHUB_SHA"))
    root=Path(__file__).resolve().parent.parent
    require(Path.cwd()==root and git("rev-parse","HEAD")==base and remote_sha(MAIN)==base,
            "scheduled recovery requires exact current main checkout")
    if remote_sha(ACTIVE) is None:
        require_idle()
        require(remote_sha(MAIN)==base,"main changed before idle confirmation")
        return "idle"
    tx,commit,record=read_active()
    phase=observe(record)
    require(phase in ("PREPARED","BOTH_COMMITTED_UNVERIFIED"),
            "conflicting active transaction; production writes blocked")
    require(remote_sha(ACTIVE)==commit,"active journal moved")
    env["RECOVERY_TRANSACTION_ID"]=tx
    try:
        require(recovery_context(tx,record,env,prepared=phase=="PREPARED"),
                "scheduled recovery not authorized")
        done=recover_active(tx)
        if phase=="PREPARED":
            require(done is None and observe(record)=="BOTH_COMMITTED_UNVERIFIED"
                    and remote_sha(ACTIVE)==commit,"prepared recovery not confirmed")
            return "refs_committed"
        require(done is not None and remote_sha(ACTIVE) is None
                and remote_sha(COMPLETED+tx)==done,"scheduled completion not confirmed")
        return "delivery_verified"
    finally:
        env.pop("RECOVERY_TRANSACTION_ID",None)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("guard", "authorize-publication", "recovery-preflight", "recovery-check", "recover", "recover-scheduled"))
    parser.add_argument("--transaction-id")
    parser.add_argument("--metadata", type=Path)
    parser.add_argument("bundle", type=Path, nargs="?")
    args = parser.parse_args()
    if args.mode == "guard":
        require_idle()
        print("Promotion journal: no active transaction")
    elif args.mode == "recover":
        recover_active(checked(SHA, args.transaction_id))
    elif args.mode == "recover-scheduled":
        disposition=recover_scheduled()
        with Path(os.environ["GITHUB_OUTPUT"]).open("a",encoding="utf-8") as out:
            print("disposition="+disposition,file=out)
        print("SCHEDULED_RECOVERY "+disposition)
    elif args.mode == "recovery-check":
        if args.bundle is None:
            parser.error("recovery-check requires bundle")
        print(recovery_check(args.bundle, args.metadata)["release_commit"])
    elif args.mode == "recovery-preflight":
        if args.bundle is None or args.transaction_id is None:
            parser.error("recovery-preflight requires a new bundle directory and --transaction-id")
        print(json.dumps(recovery_preflight(checked(SHA, args.transaction_id), args.bundle), sort_keys=True))
    else:
        if args.bundle is None:
            parser.error("authorize-publication requires bundle")
        authorize_publication(args.bundle)
        print("Promotion journal: publication authorized")
