"""Durable promotion transaction authority and exact remote ref orchestration.

A prepared record is NOT authority to publish or replay. Native local object
handling retains exact target objects and the already sealed release bundle,
not downloaded source archives.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from persist_domain_verification import REF, STATE, git, remote_sha as guard_remote_sha
from locked_geosite_inputs import manifest, verify_distribution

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
    from domain_verification_codec import read_state
    target = read_state(blob(record["target_state"], STATE))
    journal_release("receipt-target",record=record,receipt=receipt,state=target)
    if record["schema_version"]==2:
        validate_exact_transition(record,receipt,path)


def regular_blob(commit,path):
    require(re.fullmatch(r"100644 blob [0-9a-f]{40}\t"+re.escape(path),
                         git("ls-tree",commit,"--",path)),
            "unexpected transaction file type: "+path)
    return blob(commit,path)


def validate_transition_evidence(state,receipt,*,record=None):
    """Independent parking/recovery proof and immutable relevance authority."""
    from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('parking_transaction'); validate_operation = _w4_m.validate_operation; split_operations = _w4_m.split_operations
    from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('parking_recovery_transaction'); validate_recovery_operation = _w4_m.validate_operation; split_promotions = _w4_m.split_promotions
    parking,_=split_operations(receipt["exclusions"])
    recoveries,_=split_promotions(receipt["promotions"])
    cycle=record["cycle"] if record is not None else receipt.get("cycle_key")
    base=record["base_main"] if record is not None else receipt.get("base_main")
    for item in recoveries:
        if record is None:
            validate_recovery_operation(item,state,cycle,base_main=base)
            continue
        # Recompute relevance from immutable source policy, not from copied
        # DIRECT labels or the current checkout. An unclaimed optional reason
        # is not a new authorization.
        with TemporaryDirectory(prefix="geosite-recovery-policy-") as directory:
            policy=Path(directory)
            seeds=set(); traffic={}
            if "corporate_san_or_seed" in item["reasons"]:
                from locked_geosite_inputs import load_seeds
                p=policy/"seeds.tsv";p.write_bytes(regular_blob(base,"data/corporate_discovery_seeds.tsv"))
                seeds={h for _,h in load_seeds(p)}
            if "direct_traffic_candidate" in item["reasons"]:
                from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('augment_weekly_vpn_plan'); traffic_candidates = _w4_m.traffic_candidates
                p=policy/"data/auto-direct-traffic-candidates.tsv";p.parent.mkdir();p.write_bytes(regular_blob(base,str(p.relative_to(policy))))
                traffic=traffic_candidates(policy)
            validate_recovery_operation(item,state,cycle,base_main=base,seeds=seeds,traffic=traffic)
    for item in parking:
        validate_operation(item,state["domains"][item["host"]],cycle,base_main=base)


def transition_state(state,receipt,commit,stamps,*,record=None,usage=None):
    # Native result is a proposed logical transition only. Keep evidence
    # authority independent and never accept a result before that check.
    expected=journal_release("receipt-transition",state=state,receipt=receipt,
                             commit=commit,stamps=stamps,record=record,usage=usage)
    validate_transition_evidence(state,receipt,record=record)
    return expected


def validate_exact_transition(record,receipt,path):
    """Reconstruct the prepared file/State transition using trusted code.

    Not a fresh VPN observation or a full DAT rebuild. Retain the original
    sealed bundle and all existing independent release validation.
    """
    from domain_verification_codec import read_state
    from apply_auto_promotion import apply_files,reconcile_receipts,mutation_paths
    from locked_geosite_inputs import w4 as _w4_fn; _w4_m = _w4_fn('parking_recovery_transaction'); RECOVERY_KIND = _w4_m.KIND
    base,main=record["base_main"],record["target_main"]
    before=read_state(regular_blob(record["base_state"],STATE))
    after=read_state(regular_blob(record["target_state"],STATE))
    actual_usage=reconcile_receipts(base,before).get(record["cycle"],{"promotions":0,"exclusions":0})
    stamps={}
    for key in ("promotions","exclusions"):
        require(isinstance(receipt.get(key),list),"invalid promotion operations")
        for item in receipt[key]:
            require(isinstance(item,dict) and isinstance(item.get("host"),str),"invalid promotion operation")
            host=item["host"]
            if key=="promotions" and item.get("kind")==RECOVERY_KIND:
                applied=after.get("recovery_applied",{}).get(item.get("operation_id"),{})
            else:
                applied=after["domains"].get(host,{})
            stamps[host]=applied.get("applied_at")
    expected=transition_state(before,receipt,main,stamps,record=record,usage=actual_usage)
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


def journal_release(mode, *, timeout=30, **request):
    from locked_geosite_inputs import locked_cli
    result = subprocess.run([locked_cli()[1], "journal-release", mode],
                            input=canonical(request), capture_output=True, timeout=timeout)
    require(result.returncode == 0, result.stderr.decode().strip())
    return json.loads(result.stdout)


def _orchestrator_cli(*args, input_bytes=None, timeout=900):
    """Run the native promotion orchestrator; retain typed transport failures."""
    from locked_geosite_inputs import locked_cli
    result = subprocess.run([str(locked_cli()[1]), "journal-release", *map(str, args)],
                            input=input_bytes, capture_output=True, timeout=timeout)
    if result.returncode:
        message = result.stderr.decode("utf-8", "replace").strip()
        if message.startswith("ERROR: "):
            message = message.removeprefix("ERROR: ")
        if re.search(r"\bgit (?:ls-remote|fetch|push) failed\b", message):
            raise RuntimeError(message)
        raise ValueError(message or "native promotion orchestrator failed")
    return result.stdout


def orchestrator_capture_baseline(rolling_sha, repo=None):
    if repo is not None and repo != os.environ.get("GITHUB_REPOSITORY"):
        raise ValueError("native baseline capture uses the current repository")
    return json.loads(_orchestrator_cli("capture-baseline", checked(SHA, rolling_sha), timeout=180))


def orchestrator_persist_prepared(record, bundle, *, activate=False):
    raw = canonical(record)
    result = json.loads(_orchestrator_cli("prepare", "--activate=" + str(bool(activate)).lower(),
                                         str(bundle), input_bytes=raw, timeout=900))
    return result["transaction_id"], result["journal_commit"]


def orchestrator_apply_active(transaction_id):
    result = json.loads(_orchestrator_cli("apply-active", checked(SHA, transaction_id), timeout=300))
    return result["target_main"], result["target_state"]


def orchestrator_complete_active(transaction_id, bundle):
    return _orchestrator_cli("complete-active", checked(SHA, transaction_id),
                             str(bundle), timeout=900).decode("ascii").strip()


def validate_descriptor(record):
    journal_release("descriptor", record=record)
    validate_targets(record)

def verify_bundle(directory, record):
    journal_release("bundle-verify", directory=str(directory), record=record)


def identity(record):
    return digest(canonical(record))


def read_record(commit, transaction_id, destination=None):
    checked(OID, commit)
    checked(SHA, transaction_id)
    raw = blob(commit, "transaction.json")
    record = json.loads(raw)
    require(canonical(record) == raw and identity(record) == transaction_id,
            "journal descriptor identity mismatch")
    validate_descriptor(record)
    # Native object handling cannot authorize a transition: the authoritative
    # target/receipt checks above and exact remote ref checks remain independent.
    journal_release("object-read", timeout=300, record=record, commit=commit,
                    tx=transaction_id, destination=str(destination) if destination is not None else "")
    return record


def journal_remote(mode, **request):
    # Keep transport failures distinct from malformed ref/descriptor errors.
    try:
        return journal_release(mode, timeout=90, **request)
    except ValueError as error:
        if re.fullmatch(r"ERROR: git (?:ls-remote|fetch|push) failed(?: \(-?\d+\))?", str(error)):
            raise RuntimeError(str(error).removeprefix("ERROR: ")) from error
        raise


def remote_sha(ref):
    return journal_remote("remote-ref", ref=ref)


def observe(record, get_ref=None):
    """Classify exact refs; delivery is never inferred from refs alone."""
    if get_ref is not None:
        return journal_remote("remote-phase", record=record,
                              main=get_ref(MAIN), state=get_ref(REF))
    return journal_remote("remote-observe", record=record)


def fetch_record(transaction_id):
    ref = PREFIX + checked(SHA, transaction_id)
    commit = remote_sha(ref)
    require(commit is not None, "transaction journal missing")
    journal_remote("remote-fetch", ref=ref)
    require(remote_sha(ref) == commit, "journal ref moved during fetch")
    return commit, read_record(commit, transaction_id)


def persist_prepared(record, bundle, *, activate=False):
    """Store and confirm an immutable PREPARED journal before any ref writes.

    Activation is create-only and separately guarded by exact remote refs.
    """
    require(os.environ.get("GITHUB_REF") == MAIN and
            record["event"] in ("schedule", "workflow_dispatch") and
            all(record[key] == os.environ.get(env) for key, env in (
                ("base_main", "GITHUB_SHA"), ("event", "GITHUB_EVENT_NAME"),
                ("run_id", "GITHUB_RUN_ID"), ("run_attempt", "GITHUB_RUN_ATTEMPT"))),
            "journal write requires trusted current main invocation")
    validate_descriptor(record)
    verify_bundle(bundle, record)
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
    commit = journal_release("object-prepare", timeout=300, record=record, tx=tx,
                             directory=str(bundle))
    require(read_record(commit, tx) == record, "local journal verification failed")
    require(observe(record) == "PREPARED", "source refs moved before journal push")
    if record["schema_version"] == 2:
        require(capture_baseline(record["rolling_sha256"]) == record["release_baseline"],
                "release changed before journal push")
    # The native transport constructs the create-only journal/ACTIVE leases.
    journal_remote("remote-prepare", record=record, tx=tx, commit=commit, activate=activate)
    confirmed, saved = fetch_record(tx)
    require(confirmed == commit and saved == record, "journal push not confirmed")
    if activate:
        require(remote_sha(ACTIVE) == commit, "active journal push not confirmed")
    return tx, commit


def require_idle(get_ref=guard_remote_sha):
    """Fail closed on any active journal, including a malformed one.

    The workflow guard checks the active pointer before production work.
    """
    require(get_ref(ACTIVE) is None,
            "unfinished promotion transaction; production writes blocked")


def read_active():
    """Read the singleton active pointer, verifying immutable journal identity."""
    commit = remote_sha(ACTIVE)
    require(commit is not None, "no active promotion transaction")
    journal_remote("remote-fetch", ref=ACTIVE)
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
    # Targets have already been proven direct descendants. The native
    # transport requires both leases and atomic support, without fallback.
    journal_remote("remote-apply", record=record, tx=identity(record), commit=commit)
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
    verify_bundle(bundle, record)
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
    journal_release("snapshot", record=record, candidate=entries, metadata=latest)
    journal_remote("remote-fetch", ref=RELEASE)
    require(remote_sha(RELEASE) == raw_commit, "release branch moved")
    journal_release("raw-tree", timeout=300, commit=raw_commit, entries=entries, delivery=True)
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
    done = journal_release("completion-write", timeout=300, record=record, tx=tx,
                           commit=commit, proof=completion)
    require(blob(done, "delivery.json") == raw, "completion bytes changed")
    require(observe(record) == "BOTH_COMMITTED_UNVERIFIED"
            and remote_sha(ACTIVE) == commit and remote_sha(RELEASE) == before["release_commit"]
            and remote_sha(ROLLING_TAG) == before["tag_commit"], "refs changed before completion")
    journal_remote("remote-complete", record=record, tx=tx, commit=commit, done=done)
    require(remote_sha(ref) == done and remote_sha(ACTIVE) is None, "completion not confirmed")
    return done



def validate_baseline(baseline, rolling_sha):
    journal_release("baseline", baseline=baseline, rolling=rolling_sha)

def release_metadata(repo):
    require(isinstance(repo, str) and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo),
            "invalid repository")
    data = json.loads(subprocess.check_output(
        ["gh", "api", "repos/" + repo + "/releases/tags/latest-optimized"], text=True, timeout=30))
    journal_release("metadata", metadata=data)
    return data


def asset_map(metadata):
    return journal_release("assets", metadata=metadata)

def raw_tree_matches(commit, entries):
    journal_release("raw-tree", timeout=300, commit=commit, entries=entries)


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
    journal_remote("remote-fetch", ref=RELEASE)
    raw_tree_matches(raw, baseline["assets"])
    latest = release_metadata(repo)
    require(remote_sha(ROLLING_TAG) == tag and remote_sha(RELEASE) == raw
            and latest["id"] == baseline["release_id"] and asset_map(latest) == baseline["assets"],
            "rolling baseline changed during capture")
    return baseline


def restore_bundle(commit, transaction_id, destination):
    """Restore exact journal bytes without checking out or executing its tree."""
    return read_record(commit, transaction_id, destination)


def classify_release(record, candidate, metadata, tag, raw):
    """Native old/new/missing classification; independently verify exact raw Git tree."""
    result = journal_release("classify", record=record, candidate=candidate,
                             metadata=metadata, tag=tag, raw=raw)
    baseline = record["release_baseline"]
    if raw != baseline["release_commit"]:
        parent_is(raw, baseline["release_commit"])
        raw_tree_matches(raw, candidate)
    else:
        raw_tree_matches(raw, baseline["assets"])
    return result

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
    journal_remote("remote-fetch", ref=RELEASE)
    metadata = release_metadata(repo)
    result = classify_release(record, candidate, metadata, tag, raw)
    current = release_metadata(repo)
    require(remote_sha(ACTIVE) == commit and observe(record) == "BOTH_COMMITTED_UNVERIFIED"
            and remote_sha(ROLLING_TAG) == tag and remote_sha(RELEASE) == raw
            and current["id"] == metadata["id"] and asset_map(current) == asset_map(metadata),
            "remote state changed during recovery preflight")
    return dict(transaction_id=tx, journal_commit=commit, bundle_sha256=record["bundle_sha256"], **result)



def origin_ready(record, candidate, metadata, snapshot):
    """Exact origin only, never CDN convergence or authority to publish."""
    return journal_release("origin", record=record, candidate=candidate,
                           metadata=metadata, snapshot=snapshot)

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
    journal_remote("remote-fetch", ref=RELEASE)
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
    journal_remote("remote-fetch", ref=ref)
    require(remote_sha(ref) == done, "completion ref moved")
    proof = journal_release("completion-read", timeout=300, record=record, tx=tx,
                            commit=commit, done=done)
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
    require(Path.cwd()==root and git("rev-parse","HEAD")==base and guard_remote_sha(MAIN)==base,
            "scheduled recovery requires exact current main checkout")
    # Idle schedules check the active pointer before starting recovery.
    if guard_remote_sha(ACTIVE) is None:
        require_idle()
        require(guard_remote_sha(MAIN)==base,"main changed before idle confirmation")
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
    import sys
    if len(sys.argv) >= 2 and sys.argv[1] == "guard" and len(sys.argv) == 2:
        # Check the active pointer before production work.
        require_idle()
        print("Promotion journal: no active transaction")
    else:
        from locked_geosite_inputs import locked_cli
        res = subprocess.run([str(locked_cli()[1]), "journal-release", *sys.argv[1:]])
        sys.exit(res.returncode)
