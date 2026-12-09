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
from verify_geosite_distribution import CDN, manifest, verify_distribution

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
    receipt = json.loads(raw)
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
    target = json.loads(blob(record["target_state"], STATE))
    count = 0
    for key, status in (("promotions", "promoted"), ("exclusions", "excluded")):
        for item in receipt[key]:
            row = target["domains"][item["host"]]
            require(row.get("quarantine_status") == status and
                    row.get("applied_commit") == record["target_main"],
                    "target state does not record the exact applied main")
            count += 1
    require(count > 0, "empty promotion transaction")


def validate_descriptor(record):
    require(isinstance(record, dict) and set(record) == {
        "schema_version", "phase", "base_main", "base_state", "target_main", "target_state",
        "bundle_sha256", "dat_sha256", "rolling_sha256", "floor_sha256", "receipt_sha256",
        "cycle", "run_id", "run_attempt", "event"},
        "invalid journal descriptor")
    require(type(record["schema_version"]) is int and record["schema_version"] == 1
            and record["phase"] == "PREPARED", "unsupported journal phase")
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



def authorize_publication(bundle, env=None):
    """Normal publishers must be idle; active publishers must match all pins."""
    env = os.environ if env is None else env
    tx = env.get("GEOSITE_PROMOTION_TRANSACTION")
    if tx is None:
        require_idle()
        return None
    checked(SHA, tx)
    active_tx, commit, record = read_active()
    require(active_tx == tx and env.get("GITHUB_REF") == MAIN
            and env.get("GEOSITE_ROLLING_ONLY") == "true"
            and all(env.get(k) == record[v] for k, v in (
                ("GITHUB_SHA", "target_main"), ("GITHUB_EVENT_NAME", "event"),
                ("GITHUB_RUN_ID", "run_id"), ("GITHUB_RUN_ATTEMPT", "run_attempt"),
                ("BUNDLE_SHA", "bundle_sha256"), ("CANDIDATE_SHA", "dat_sha256"),
                ("ROLLING_SHA", "rolling_sha256"))), "publication identity mismatch")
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
    require(tx == transaction_id and os.environ.get("GITHUB_SHA") == record["base_main"],
            "completion requires the initiating run")
    env = dict(os.environ, GITHUB_SHA=record["target_main"],
               GEOSITE_PROMOTION_TRANSACTION=tx, GEOSITE_ROLLING_ONLY="true",
               BUNDLE_SHA=record["bundle_sha256"], CANDIDATE_SHA=record["dat_sha256"],
               ROLLING_SHA=record["rolling_sha256"])
    require(authorize_publication(bundle, env) == (tx, commit, record), "completion identity changed")
    repo = os.environ["GITHUB_REPOSITORY"]
    before = delivery_snapshot(record, bundle, repo)
    counts = verify_distribution(bundle / SEAL, record["bundle_sha256"],
                                 repo, os.environ["GITHUB_STEP_SUMMARY"])
    require(counts == {"release": 43, "cdn": 38}, "incomplete delivery verification")
    require(delivery_snapshot(record, bundle, repo) == before, "delivery refs or metadata changed")
    require(authorize_publication(bundle, env) == (tx, commit, record), "completion identity changed")
    completion = dict(schema_version=1, phase="VERIFIED", transaction_id=tx,
                      journal_commit=commit, target_main=record["target_main"],
                      target_state=record["target_state"], bundle_sha256=record["bundle_sha256"],
                      dat_sha256=record["dat_sha256"], run_id=record["run_id"],
                      run_attempt=record["run_attempt"], downloads=counts, **before)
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


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("guard", "authorize-publication"))
    parser.add_argument("bundle", type=Path, nargs="?")
    args = parser.parse_args()
    if args.mode == "guard":
        require_idle()
        print("Promotion journal: no active transaction")
    else:
        if args.bundle is None:
            parser.error("authorize-publication requires bundle")
        authorize_publication(args.bundle)
        print("Promotion journal: publication authorized")
