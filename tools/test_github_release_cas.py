"""Isolated transport tests; no credentials or real GitHub requests."""
import hashlib
import json
import os
import subprocess
import shutil
import stat
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zipfile

import geosite_test_support as archive
from locked_geosite_inputs import SnapshotMissing, SnapshotIntegrityError, locked_cli, reviewed_tree_cli, require


def legacy_write_entry(z, name, path):
    # Independent oracle: previous deterministic Python ZIP encoder.
    require(path.is_file() and not path.is_symlink(), f"not a regular file: {name}")
    info = zipfile.ZipInfo(name)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | 0o644) << 16
    with path.open("rb") as source, z.open(info, "w") as dest:
        shutil.copyfileobj(source, dest)


def canonical(obj):
    # Original Python writer encoding, kept as an independent byte oracle.
    return (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode()


def object_name(entry):
    return "sha256-" + entry["sha256"]


def parse_manifest(raw, name, lock_path=None):
    args = [locked_cli()[1], "reviewed-tree", "release-manifest", name]
    if lock_path is not None:
        args.append(lock_path)
    result = subprocess.run(args, input=raw, capture_output=True)
    if result.returncode:
        raise ValueError(result.stderr.decode().strip())
    return json.loads(raw)


def release_inventory():
    return {asset["name"]: asset for asset in json.loads(reviewed_tree_cli("release-inventory"))}


def cleanup_orphans(assets, work, now, pending=()):
    request = dict(assets=[dict(asset, name=name) for name, asset in assets.items()],
                   pending=list(pending), now=now.isoformat())
    result = subprocess.run([locked_cli()[1], "reviewed-tree", "release-gc", work],
                            input=json.dumps(request).encode(), capture_output=True)
    if result.stdout:
        for name in json.loads(result.stdout):
            del assets[name]
    error = result.stderr.decode().strip()
    if "Release CAS exact-lock manifest missing" in error:
        raise SnapshotMissing("Release CAS exact-lock manifest missing")
    require(result.returncode == 0, error)


class ReleaseCASTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        tree = self.root / "domain-list-community"
        (tree / "data").mkdir(parents=True)
        (tree / "data/example").write_bytes(b"example.test\n")
        (tree / "LICENSE").write_bytes(b"fixture license\n")
        pack = self.root / "tree.zip"
        with zipfile.ZipFile(pack, "w") as z:
            for name, path in sorted(archive.data_paths(tree).items()):
                legacy_write_entry(z, name, path)
        raw = b"full:example.test\n"
        row = dict(name="fixture", repository="test/fixture", revision="a"*40,
                   url="https://raw.githubusercontent.com/test/fixture/"+"a"*40+"/input.txt",
                   asset=None, output="input.txt", size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        self.lock = self.root / "lock.json"
        self.lock.write_text(json.dumps(dict(schema=1, sources=[row],
            domain_list_community=dict(repository="v2fly/domain-list-community", revision="b"*40,
                archive_tree_sha256=archive.data_digest(tree)))))
        self.row = row
        entry = {k: row[k] for k in ("size", "sha256")}
        self.tree_entry = dict(size=pack.stat().st_size, sha256=archive.file_sha(pack))
        self.name = "lock-" + archive.file_sha(self.lock) + ".json"
        self.manifest = dict(schema=1, lock_sha256=archive.file_sha(self.lock),
                             sources={"input.txt": entry}, tree=self.tree_entry)
        self.assets = {self.name: canonical(self.manifest),
                       object_name(entry): raw, object_name(self.tree_entry): pack.read_bytes()}
        self.dest = self.root / "restored"
        # Exercise the real Go CLI and curl argument contract, without network.
        self.public_assets = self.root / "public-assets"
        self.public_assets.mkdir()
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        curl = bin_dir / "curl"
        curl.write_text("""#!/usr/bin/env python3
import os
from pathlib import Path
import sys
args = sys.argv[1:]
assert args[0] == "-q"
assert args[args.index("--proto") + 1] == "=https"
assert "--header" not in args and "-H" not in args
if args[-1] == "https://api.github.com/repos/SpeedeMiner/Geosite-ru-light/releases/tags/locked-inputs-cas":
    assert args == ["-q", "-sS", "--proto", "=https", "--connect-timeout", "5", "--max-time", "10", "-o", os.devnull, "-w", "%{http_code}", "--", args[-1]]
    print(os.getenv("FIXTURE_RELEASE_STATUS", "200"), end="")
    sys.exit(int(os.getenv("FIXTURE_RELEASE_EXIT", "0")))
assert args[args.index("--proto-redir") + 1] == "=https"
candidate = os.getenv("FIXTURE_CANDIDATE_SHA")
if candidate and args[-1] == "https://raw.githubusercontent.com/SpeedeMiner/Geosite-ru-light/" + candidate + "/data/geosite-inputs.lock.json":
    assert args[args.index("--max-filesize") + 1] == str(4 * 1024 * 1024)
    Path(args[args.index("-o") + 1]).write_bytes(Path(os.environ["FIXTURE_CANDIDATE_LOCK"]).read_bytes())
    print("200", end="")
    sys.exit(0)
if args[-1] == "https://raw.githubusercontent.com/test/fixture/" + "a" * 40 + "/input.txt":
    Path(args[args.index("-o") + 1]).write_bytes(Path(os.environ["FIXTURE_PINNED_INPUT"]).read_bytes())
    print("200", end="")
    sys.exit(0)
prefix = "https://github.com/SpeedeMiner/Geosite-ru-light/releases/download/locked-inputs-cas/"
assert args[-1].startswith(prefix)
name = args[-1].removeprefix(prefix)
assert name == Path(name).name
status = os.getenv("FIXTURE_CAS_STATUS")
source = Path(os.environ["FIXTURE_CAS_ASSETS"]) / name
if status or not source.is_file():
    print(status or "404", end="")
    sys.exit(22)
Path(args[args.index("-o") + 1]).write_bytes(source.read_bytes())
print("200", end="")
""")
        curl.chmod(0o755)
        env = patch.dict(os.environ, PATH=str(bin_dir) + os.pathsep + os.environ["PATH"],
                         FIXTURE_CAS_ASSETS=str(self.public_assets), GH_TOKEN="fixture-not-used")
        env.start()
        self.addCleanup(env.stop)
        self.sync_assets()
        self.delete_log = self.root / "deletes.jsonl"
        gh = bin_dir / "gh"
        gh.write_text("""#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys
args = sys.argv[1:]
assert args[:3] == ["api", "--method", "DELETE"]
assert args[3].startswith("repos/SpeedeMiner/Geosite-ru-light/releases/assets/")
log = Path(os.environ["FIXTURE_CAS_ASSETS"]).parent / "deletes.jsonl"
with log.open("a") as stream:
    print(json.dumps(args), file=stream)
if args[3].endswith("/" + os.getenv("FIXTURE_DELETE_FAIL", "never")):
    sys.exit(1)
""")
        gh.chmod(0o755)

    def writer_env(self, **overrides):
        return patch.dict(os.environ, dict(GITHUB_ACTIONS="true", GITHUB_REPOSITORY=archive.CAS_REPO,
                          GITHUB_REF="refs/heads/main", GITHUB_EVENT_NAME="workflow_dispatch",
                          GITHUB_WORKFLOW_REF=archive.CAS_WORKFLOW, GH_TOKEN="fixture") | overrides)

    def deletes(self):
        if not self.delete_log.exists():
            return []
        return [json.loads(line) for line in self.delete_log.read_text().splitlines()]

    def sync_assets(self):
        for path in self.public_assets.iterdir():
            path.unlink()
        for name, raw in self.assets.items():
            (self.public_assets / name).write_bytes(raw)

    def restore(self):
        self.sync_assets()
        archive.restore_release(self.dest, self.lock)

    def test_manifest_validation_shared_by_writer_and_gc(self):
        import copy

        raw = self.assets[self.name]
        self.assertEqual(parse_manifest(raw, self.name), self.manifest)
        self.assertEqual(parse_manifest(raw, self.name, self.lock), self.manifest)
        for field, value in (("schema", True), ("schema", 1.0),
                             ("lock_sha256", "c" * 64), ("sources", {}),
                             ("sources", {"../bad.txt": self.manifest["tree"]}),
                             ("tree", {"size": True, "sha256": "a" * 64}),
                             ("tree", {"size": archive.CAS_MAX_PACK + 1, "sha256": "a" * 64})):
            with self.subTest(field=field, value=value):
                changed = dict(self.manifest, **{field: value})
                with self.assertRaises(ValueError):
                    parse_manifest(canonical(changed), self.name)
        for invalid in (raw.rstrip(), raw.replace(b'"schema": 1', b'"schema": 1, "schema": 1'),
                        b"{}", b"null"):
            with self.assertRaises(ValueError):
                parse_manifest(invalid, self.name)
        with self.assertRaisesRegex(ValueError, "invalid Release CAS manifest"):
            parse_manifest(raw, self.name + ".bak")
        changed = copy.deepcopy(self.manifest)
        changed["sources"]["input.txt"]["sha256"] = "0" * 64
        changed_raw = canonical(changed)
        self.assertEqual(parse_manifest(changed_raw, self.name), changed)
        with self.assertRaisesRegex(ValueError, "source identity mismatch"):
            parse_manifest(changed_raw, self.name, self.lock)
        changed["lock_sha256"] = "c" * 64
        with self.assertRaisesRegex(ValueError, "lock mismatch"):
            parse_manifest(canonical(changed), "lock-" + "c" * 64 + ".json", self.lock)

    def test_public_read_exact_source_and_tree(self):
        self.restore()
        self.assertEqual((self.dest/"inputs/input.txt").read_bytes(), b"full:example.test\n")
        archive.verify_restored(self.dest, self.lock)

    def test_independent_public_readback_through_go_cli(self):
        candidate = "c" * 40
        expected = ("RELEASE_CAS public readback verified lock_sha256=" + archive.file_sha(self.lock)
                    + " sources=2\n").encode()
        args = [locked_cli()[1], "reviewed-tree", "release-verify"]
        with patch.dict(os.environ, FIXTURE_CANDIDATE_SHA=candidate,
                        FIXTURE_CANDIDATE_LOCK=str(self.lock), GH_TOKEN=""):
            for lock_path, ref in ((self.lock, ""), (self.root / "absent", candidate)):
                with self.subTest(ref=ref):
                    result = subprocess.run([*args, lock_path, ref], capture_output=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, expected)
            result = subprocess.run([*args, self.lock, "main"], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"candidate must be an exact commit SHA", result.stderr)
            self.assertEqual(result.stdout, b"")
            # A missing manifest or corrupt referenced object must never emit success.
            for name in (self.name, object_name(self.row)):
                original = self.assets[name]
                self.assets[name] = b"corrupt"
                self.sync_assets()
                result = subprocess.run([*args, self.lock, candidate], capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")
                self.assets[name] = original
            self.sync_assets()
            del self.assets[self.name]
            self.sync_assets()
            result = subprocess.run([*args, self.lock, candidate], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
            self.assertIn(b"manifest missing", result.stderr)
        self.assertEqual(self.deletes(), [])

    def test_missing_manifest_is_only_cache_miss(self):
        del self.assets[self.name]
        with self.assertRaises(SnapshotMissing):
            self.restore()
        self.assertFalse(self.dest.exists())

    def test_missing_referenced_object_is_fatal(self):
        del self.assets[object_name(self.row)]
        with self.assertRaises(SnapshotIntegrityError):
            self.restore()
        self.assertFalse(self.dest.exists())

    def test_wrong_size_or_digest_is_fatal(self):
        name = object_name(self.row)
        for raw in (b"x", b"x"*self.row["size"]):
            with self.subTest(raw=raw):
                self.assets[name] = raw
                with self.assertRaises(SnapshotIntegrityError):
                    self.restore()
                self.assertFalse(self.dest.exists())

    def test_manifest_cannot_override_reviewed_pin(self):
        self.manifest["sources"]["input.txt"]["sha256"] = "0"*64
        self.assets[self.name] = canonical(self.manifest)
        with self.assertRaisesRegex(ValueError, "source identity mismatch"):
            self.restore()
        self.assertFalse(self.dest.exists())

    def test_tree_pack_hash_is_checked(self):
        self.assets[object_name(self.tree_entry)] = b"x"*self.tree_entry["size"]
        with self.assertRaises(SnapshotIntegrityError):
            self.restore()
        self.assertFalse(self.dest.exists())

    def test_tree_pack_rejects_mismatched_local_header_even_with_matching_sha(self):
        tree_name = object_name(self.tree_entry)
        pack = self.assets.pop(tree_name)
        self.assertEqual(pack[:4], b"PK\x03\x04")
        pack = pack[:30] + b"X" + pack[31:]
        entry = {"size": len(pack), "sha256": hashlib.sha256(pack).hexdigest()}
        self.assets[object_name(entry)] = pack
        self.assets[self.name] = canonical(dict(self.manifest, tree=entry))
        with self.assertRaisesRegex(ValueError, "local header name differs"):
            self.restore()
        self.assertFalse(self.dest.exists())

    def test_private_zip_writer_preserves_inventory_and_fails_closed(self):
        tree = self.root / "domain-list-community"
        inputs = self.root / "inputs"
        inputs.mkdir()
        payload = inputs / self.row["output"]
        payload.write_bytes(self.assets[object_name(self.row)])
        paths = archive.data_paths(tree)
        paths.update({archive.LOCK_ENTRY: self.lock, "inputs/input.txt": payload})
        oracle = self.root / "legacy.zip"
        with zipfile.ZipFile(oracle, "w") as z:
            for name, path in sorted(paths.items()):
                legacy_write_entry(z, name, path)
        output = self.root / "new.zip"
        archive.create(inputs, tree, output, self.lock)
        with zipfile.ZipFile(output) as new, zipfile.ZipFile(oracle) as old:
            self.assertEqual(new.namelist(), old.namelist())
            self.assertEqual({n: new.read(n) for n in new.namelist()},
                             {n: old.read(n) for n in old.namelist()})
        repeat = self.root / "repeat.zip"
        archive.create(inputs, tree, repeat, self.lock)
        self.assertEqual(output.read_bytes(), repeat.read_bytes())
        archive.restore(output, self.dest, self.lock)
        archive.restore(oracle, self.root / "legacy-restored", self.lock)
        with self.assertRaisesRegex(ValueError, "already exists"):
            archive.create(inputs, tree, output, self.lock)
        failed = self.root / "failed.zip"
        payload.write_bytes(b"x" * self.row["size"])
        with self.assertRaisesRegex(ValueError, "payload SHA-256"):
            archive.create(inputs, tree, failed, self.lock)
        self.assertFalse(failed.exists())
        self.assertEqual(list(self.root.glob(".geosite-archive-*")), [])

    def test_writer_rejects_pr_and_non_main(self):
        base = dict(GITHUB_ACTIONS="true", GITHUB_REPOSITORY=archive.CAS_REPO,
                   GITHUB_REF="refs/heads/main", GITHUB_EVENT_NAME="workflow_dispatch",
                   GITHUB_WORKFLOW_REF=archive.CAS_WORKFLOW, GH_TOKEN="fixture")
        for key, value in (("GITHUB_EVENT_NAME", "pull_request"),
                           ("GITHUB_REF", "refs/heads/feature"),
                           ("GITHUB_WORKFLOW_REF", "other"), ("GH_TOKEN", "")):
            with self.subTest(key=key):
                env = dict(os.environ, **base)
                env[key] = value
                result = subprocess.run(
                    [locked_cli()[1], "reviewed-tree", "release-pack-publish", self.dest],
                    input=self.lock.read_bytes(), capture_output=True, env=env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"trusted main", result.stderr)

    def test_release_creation_and_candidate_lock_through_go_cli(self):
        gh = self.root / "bin" / "gh"
        gh.write_text("""#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys
root = Path(os.environ["FIXTURE_CAS_ASSETS"]).parent
with (root / "gh.jsonl").open("a") as stream:
    print(json.dumps(sys.argv[1:]), file=stream)
if os.getenv("FIXTURE_GH_FAIL"):
    sys.exit(1)
if sys.argv[1] == "api":
    sys.stdout.buffer.write((root / "candidate.json").read_bytes())
""")
        gh.chmod(0o755)
        candidate = "b" * 40
        raw = self.lock.read_bytes() + b"\r\n"
        (self.root / "candidate.json").write_bytes(raw)
        log = self.root / "gh.jsonl"
        def calls():
            return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        def run(*args):
            return subprocess.run([locked_cli()[1], "reviewed-tree", *args], capture_output=True)
        with self.writer_env(GITHUB_SHA="a" * 40):
            self.assertEqual(run("release-ensure").returncode, 0)
            for status, exit_code in (("403", "0"), ("503", "0"), ("404", "7"), ("bad", "0")):
                with patch.dict(os.environ, FIXTURE_RELEASE_STATUS=status, FIXTURE_RELEASE_EXIT=exit_code):
                    result = run("release-ensure")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(b"CAS release lookup failed", result.stderr)
            with patch.dict(os.environ, FIXTURE_RELEASE_STATUS="404", GITHUB_SHA="main"):
                self.assertNotEqual(run("release-ensure").returncode, 0)
            with patch.dict(os.environ, GITHUB_EVENT_NAME="pull_request", FIXTURE_RELEASE_STATUS="404"):
                self.assertNotEqual(run("release-ensure").returncode, 0)
                self.assertNotEqual(run("release-seed-lock", self.lock, candidate).returncode, 0)
            self.assertNotEqual(run("release-seed-lock", self.lock, "main").returncode, 0)
            result = run("release-seed-lock", self.lock, "")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, self.lock.read_bytes())
            self.assertEqual(calls(), [])
            with patch.dict(os.environ, FIXTURE_RELEASE_STATUS="404"):
                self.assertEqual(run("release-ensure").returncode, 0)
            self.assertEqual(calls(), [["release", "create", archive.CAS_TAG, "--repo", archive.CAS_REPO,
                "--target", "a" * 40, "--prerelease", "--latest=false", "--title", "Locked inputs CAS",
                "--notes", "Service storage only. Not a GeoSite distribution release."]])
            result = run("release-seed-lock", self.lock, candidate)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, raw)
            self.assertEqual(calls()[-1], ["api", "-H", "Accept: application/vnd.github.raw+json",
                f"repos/{archive.CAS_REPO}/contents/data/geosite-inputs.lock.json?ref={candidate}"])
            changed = json.loads(raw)
            changed["sources"][0]["name"] = "changed"
            (self.root / "candidate.json").write_text(json.dumps(changed))
            result = run("release-seed-lock", self.lock, candidate)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
            self.assertIn(b"candidate source registry changed", result.stderr)
            with patch.dict(os.environ, FIXTURE_GH_FAIL="1", FIXTURE_RELEASE_STATUS="404"):
                for args in (("release-ensure",), ("release-seed-lock", self.lock, candidate)):
                    result = run(*args)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, b"")

    def test_seed_prepares_same_snapshot_without_private_zip(self):
        self.restore()
        expected = {p.relative_to(self.dest): p.read_bytes()
                    for p in self.dest.rglob("*") if p.is_file()}
        # Verify the retained preparation command and the complete seed path.
        # The public snapshot already exists: only read-only GH calls are allowed.
        work = self.root / "seed-work"
        work.mkdir(mode=0o700)
        tmp = self.root / "seed-temp"
        tmp.mkdir()
        gh = self.root / "bin" / "gh"
        gh.write_text('''#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys
args = sys.argv[1:]
root = Path(os.environ["FIXTURE_CAS_ASSETS"]).parent
with (root / "seed-gh.jsonl").open("a") as stream:
    print(json.dumps(args), file=stream)
api = "repos/SpeedeMiner/Geosite-ru-light/releases"
if args == ["api", api + "/tags/locked-inputs-cas"]:
    print(json.dumps(dict(tag_name="locked-inputs-cas", draft=False, prerelease=True, id=123)))
elif args == ["api", "--paginate", "--slurp", api + "/123/assets?per_page=100"]:
    print((root / "seed-inventory.json").read_text())
else:
    sys.exit(1)
''')
        (self.root / "seed-inventory.json").write_text(json.dumps([[
            dict(name=n, id=i, size=len(data), state="uploaded",
                 digest="sha256:" + hashlib.sha256(data).hexdigest(),
                 updated_at="2999-01-01T00:00:00Z")
            for i, (n, data) in enumerate(self.assets.items(), 1)]]))
        binary = locked_cli()[1]
        seed_args = [binary, "reviewed-tree", "release-seed", self.lock, ""]
        with self.writer_env(), patch.dict(os.environ, GIT_ALLOW_PROTOCOL="", TMPDIR=str(tmp)):
            result = subprocess.run([binary, "reviewed-tree", "release-seed-prepare",
                                     self.lock, ""], cwd=work, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            snapshot = work / "snapshot"
            actual = {p.relative_to(snapshot): p.read_bytes()
                      for p in snapshot.rglob("*") if p.is_file()}
            self.assertEqual(actual, expected)
            self.assertFalse((work / "inputs.zip").exists())
            archive.seed_release(self.lock)
            log = self.root / "seed-gh.jsonl"
            before = log.read_bytes()
            self.assertEqual(len(before.splitlines()), 2)
            for name in (self.name, object_name(self.row)):
                path = self.public_assets / name
                path.write_bytes(b"bad")
                with self.assertRaises(ValueError):
                    archive.seed_release(self.lock)
                self.assertEqual(log.read_bytes(), before)
                path.write_bytes(self.assets[name])
            with patch.dict(os.environ, GITHUB_EVENT_NAME="pull_request"):
                with self.assertRaises(ValueError):
                    archive.seed_release(self.lock)
                result = subprocess.run(seed_args, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"trusted main", result.stderr)
                self.assertEqual(log.read_bytes(), before)
            self.assertEqual(list(tmp.iterdir()), [])
        self.assertEqual({p.name: p.read_bytes() for p in self.public_assets.iterdir()}, self.assets)

    def test_seed_missing_manifest_uses_exact_pinned_upstream(self):
        tree = self.root / "domain-list-community"
        subprocess.run(["git", "init", "-q", tree], check=True)
        subprocess.run(["git", "-C", tree, "add", "LICENSE", "data"], check=True)
        subprocess.run(["git", "-C", tree, "-c", "user.name=fixture", "-c",
                        "user.email=fixture@example.test", "commit", "-qm", "fixture"], check=True)
        raw = json.loads(self.lock.read_bytes())
        raw["domain_list_community"]["revision"] = subprocess.check_output(
            ["git", "-C", tree, "rev-parse", "HEAD"], text=True).strip()
        self.lock.write_text(json.dumps(raw) + "\n")
        pinned = self.root / "pinned.txt"
        pinned.write_bytes(self.assets[object_name(self.row)])
        work = self.root / "seed-work"
        work.mkdir(mode=0o700)
        with self.writer_env(), patch.dict(os.environ, GIT_ALLOW_PROTOCOL="file",
             GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_COUNT="1",
             GIT_CONFIG_KEY_0=f"url.{tree.as_uri()}.insteadOf",
             GIT_CONFIG_VALUE_0="https://github.com/v2fly/domain-list-community.git",
             FIXTURE_PINNED_INPUT=str(pinned)):
            result = subprocess.run([locked_cli()[1], "reviewed-tree", "release-seed-prepare",
                                     self.lock, ""], cwd=work, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'"failure_reason":"snapshot_missing"', result.stdout)
        self.assertIn(b'"fetch_method":"pinned_upstream"', result.stdout)
        snapshot = work / "snapshot"
        self.assertEqual((snapshot / "geosite-inputs.lock.json").read_bytes(),
                         self.lock.read_bytes())
        self.assertEqual((snapshot / "inputs/input.txt").read_bytes(), pinned.read_bytes())
        self.assertEqual((snapshot / "domain-list-community/data/example").read_bytes(),
                         (tree / "data/example").read_bytes())
        self.assertFalse((snapshot / "domain-list-community/.git").exists())

    def test_release_inventory_through_go_cli(self):
        release = dict(tag_name=archive.CAS_TAG, draft=False, prerelease=True, id=123)
        first = dict(name="sha256-" + "a" * 64, id=1, size=0, state="uploaded",
                     extra={"x": 42})
        second = dict(name=self.name, id=2, size=10)
        metadata = self.root / "release.json"
        pages = self.root / "pages.json"
        metadata.write_text(json.dumps(release))
        pages.write_text(json.dumps([[first], [second]]))
        gh = self.root / "bin" / "gh"
        gh.write_text("""#!/usr/bin/env python3
import os
from pathlib import Path
import sys
root = Path(os.environ["FIXTURE_CAS_ASSETS"]).parent
api = "repos/SpeedeMiner/Geosite-ru-light/releases"
args = sys.argv[1:]
if args == ["api", api + "/tags/locked-inputs-cas"]:
    print((root / "release.json").read_text())
elif args == ["api", "--paginate", "--slurp", api + "/123/assets?per_page=100"]:
    print((root / "pages.json").read_text())
else:
    sys.exit(2)
""")
        gh.chmod(0o755)
        env = dict(GITHUB_ACTIONS="true", GITHUB_REPOSITORY=archive.CAS_REPO,
                   GITHUB_REF="refs/heads/main", GITHUB_EVENT_NAME="workflow_dispatch",
                   GITHUB_WORKFLOW_REF=archive.CAS_WORKFLOW, GH_TOKEN="fixture")
        with patch.dict(os.environ, env):
            self.assertEqual(list(release_inventory().items()),
                             [(first["name"], first), (second["name"], second)])
            pages.write_text(json.dumps([[]]))
            self.assertEqual(release_inventory(), {})
            pages.write_text(json.dumps([[first], [first]]))
            with self.assertRaisesRegex(ValueError, "unexpected CAS asset inventory"):
                release_inventory()
            metadata.write_text(json.dumps(dict(release, draft=True)))
            with self.assertRaisesRegex(ValueError, "unexpected CAS release metadata"):
                release_inventory()
            with patch.dict(os.environ, GITHUB_EVENT_NAME="pull_request"):
                with self.assertRaisesRegex(ValueError, "trusted main"):
                    release_inventory()

    def test_resolver_requires_release_readback_and_rejects_corruption(self):
        from locked_geosite_inputs import prepare_reviewed, offline_sources
        lockdir = self.root / "data"
        lockdir.mkdir()
        (lockdir / "geosite-inputs.lock.json").write_bytes(self.lock.read_bytes())
        old = Path.cwd()
        self.addCleanup(os.chdir, old)
        os.chdir(self.root)
        # The fixture source tree must not exist at the materialization destination.
        (self.root / "domain-list-community").rename(self.root / "original-tree")
        lock = json.loads(self.lock.read_text())
        with patch.dict(os.environ, GIT_ALLOW_PROTOCOL="", FIXTURE_CAS_STATUS="404"):
            with self.assertRaises(SnapshotMissing):
                prepare_reviewed(lock, offline_sources(lock), release=True, require_durable=True)
        payload = self.public_assets / object_name(self.manifest["sources"]["input.txt"])
        original = payload.read_bytes()
        payload.write_bytes(b"x" * len(original))
        with patch.dict(os.environ, GIT_ALLOW_PROTOCOL=""):
            with self.assertRaises(SnapshotIntegrityError) as caught:
                prepare_reviewed(lock, offline_sources(lock), release=True)
            self.assertEqual(caught.exception.row, self.row)
            self.assertEqual(caught.exception.reason, "checksum_mismatch")
            self.assertFalse(Path("input.txt").exists())
            payload.write_bytes(original)
            prepare_reviewed(lock, offline_sources(lock), release=True, require_durable=True)
        self.assertEqual(Path("input.txt").read_bytes(), b"full:example.test\n")

    def test_manifest_network_error_does_not_fall_back(self):
        with patch.dict(os.environ, FIXTURE_CAS_STATUS="503"), \
             self.assertRaisesRegex(ValueError, "transport failure"):
            self.restore()
        self.assertFalse(self.dest.exists())

    def test_manifest_last_dedup_and_capacity(self):
        self.restore()
        for path in self.public_assets.iterdir():
            path.unlink()
        log = self.root / "uploads.jsonl"
        gh = self.root / "bin" / "gh"
        gh.write_text('''#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys
args = sys.argv[1:]
root = Path(os.environ["FIXTURE_CAS_ASSETS"]).parent
api = "repos/SpeedeMiner/Geosite-ru-light/releases"
if args == ["api", api + "/tags/locked-inputs-cas"]:
    print(json.dumps(dict(tag_name="locked-inputs-cas", draft=False, prerelease=True, id=123)))
    sys.exit(0)
if args == ["api", "--paginate", "--slurp", api + "/123/assets?per_page=100"]:
    print((root / "pages.json").read_text())
    sys.exit(0)
assert args[:3] == ["release", "upload", "locked-inputs-cas"]
assert args[4:] == ["--repo", "SpeedeMiner/Geosite-ru-light"]
path = Path(args[3])
assets = Path(os.environ["FIXTURE_CAS_ASSETS"])
with (assets.parent / "uploads.jsonl").open("a") as stream:
    print(json.dumps(path.name), file=stream)
with (assets / path.name).open("xb") as target:
    target.write(path.read_bytes())
''')
        def calls():
            return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        def inventory(assets):
            (self.root / "pages.json").write_text(json.dumps([[dict(asset, name=name)
                for name, asset in assets.items()]]))
        with self.writer_env():
            # A recent orphan cannot be collected to make room. Exercise the
            # production capacity limit without creating a multi-GiB fixture.
            orphan = "sha256-" + "c" * 64
            inventory({orphan: dict(id=1, size=archive.STORE_MAX_BYTES,
                state="uploaded", digest="sha256:" + "c" * 64,
                updated_at="2999-01-01T00:00:00Z")})
            with self.assertRaisesRegex(ValueError,"capacity"):
                archive.upload_snapshot(self.dest, self.lock)
            self.assertEqual(calls(),[])
            # A reused object is not uploaded again, but must be read back.
            name = object_name(self.row)
            raw = self.assets[name]
            reused = {name: dict(id=2, size=len(raw), state="uploaded",
                digest="sha256:" + "0" * 64, updated_at="2999-01-01T00:00:00Z")}
            inventory(reused)
            with self.assertRaisesRegex(ValueError, "refusing overwrite"):
                archive.upload_snapshot(self.dest, self.lock)
            self.assertEqual(calls(), [])
            reused[name]["digest"] = "sha256:" + hashlib.sha256(raw).hexdigest()
            inventory(reused)
            (self.public_assets / name).write_bytes(raw)
            archive.upload_snapshot(self.dest, self.lock)
            # Fresh admission uses native Go ZIP bytes, not the legacy fixture.
            # Verify its content and canonical manifest independently before
            # using the actual admitted identities as the retry inventory.
            tree_name, manifest_name = calls()
            self.assertEqual(manifest_name, self.name)
            tree_pack = self.public_assets / tree_name
            tree_entry = dict(size=tree_pack.stat().st_size, sha256=archive.file_sha(tree_pack))
            self.assertEqual(tree_name, object_name(tree_entry))
            with zipfile.ZipFile(tree_pack) as z:
                paths = archive.data_paths(self.dest / "domain-list-community")
                self.assertEqual(z.namelist(), sorted(paths))
                self.assertEqual({n: z.read(n) for n in z.namelist()},
                                 {n: p.read_bytes() for n, p in paths.items()})
            admitted = {name: raw, tree_name: tree_pack.read_bytes(),
                        self.name: canonical(dict(self.manifest, tree=tree_entry))}
            self.assertEqual({p.name: p.read_bytes() for p in self.public_assets.iterdir()}, admitted)
            # Re-admit the existing exact manifest without uploading anything,
            # even when a different valid compressor produces another tree pack.
            inventory({n: dict(id=i, size=len(data), state="uploaded",
                digest="sha256:" + hashlib.sha256(data).hexdigest(),
                updated_at="2999-01-01T00:00:00Z")
                for i, (n, data) in enumerate(admitted.items(), 1)})
            before = calls()
            work = self.root / "retry"
            work.mkdir()
            pack = work / "tree.zip"
            with zipfile.ZipFile(pack, "w") as z:
                for n, path in sorted(archive.data_paths(self.dest / "domain-list-community").items()):
                    info = zipfile.ZipInfo(n)
                    info.create_system = 3
                    info.external_attr = 0o100644 << 16
                    z.writestr(info, path.read_bytes())
            self.assertNotEqual(archive.file_sha(pack), tree_entry["sha256"])
            result = subprocess.run([locked_cli()[1], "reviewed-tree", "release-publish",
                self.dest, pack, work], input=self.lock.read_bytes(), capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(calls(), before)
            self.assertEqual((work / "readback" / "geosite-inputs.lock.json").read_bytes(),
                             self.lock.read_bytes())
            # A corrupt existing manifest cannot be replaced or repaired by upload.
            (self.public_assets / self.name).write_bytes(b"{}")
            with self.assertRaises(ValueError):
                archive.upload_snapshot(self.dest, self.lock)
            self.assertEqual(calls(), before)
            (self.public_assets / self.name).write_bytes(admitted[self.name])
        self.assertEqual(calls()[-1],self.name)
        self.assertEqual({p.name: p.read_bytes() for p in self.public_assets.iterdir()}, admitted)

    def test_stage_release_dedup_order_and_integrity(self):
        self.restore()
        raw = json.loads(self.lock.read_bytes())
        duplicate = dict(self.row, name="duplicate", output="duplicate.txt")
        raw["sources"].append(duplicate)
        (self.dest / "inputs/duplicate.txt").write_bytes(b"full:example.test\n")
        lock = json.dumps(raw).encode()
        name = "lock-" + hashlib.sha256(lock).hexdigest() + ".json"
        expected = dict(self.manifest, lock_sha256=hashlib.sha256(lock).hexdigest(),
                        sources={**self.manifest["sources"], "duplicate.txt": self.manifest["sources"]["input.txt"]})
        def stage(work, lock_bytes):
            work.mkdir()
            return subprocess.run([locked_cli()[1], "reviewed-tree", "stage-release", self.dest,
                                   self.root / "tree.zip", work], input=lock_bytes, capture_output=True)
        work = self.root / "stage"
        result = stage(work, lock)
        self.assertEqual(result.returncode, 0, result.stderr)
        names = [object_name(self.row), object_name(self.tree_entry), name]
        self.assertEqual(json.loads(result.stdout), names)
        self.assertEqual(set(p.name for p in work.iterdir()), set(names))
        self.assertEqual((work / name).read_bytes(), canonical(expected))
        for obj in names[:-1]:
            self.assertEqual((work / obj).read_bytes(), self.assets[obj])
        (self.dest / "inputs/duplicate.txt").write_bytes(b"x" * duplicate["size"])
        work = self.root / "corrupt"
        result = stage(work, lock)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["Reason"], "checksum_mismatch")
        self.assertFalse((work / name).exists())
        credential = b"-----BEGIN PRIVATE KEY-----"
        (self.dest / "inputs/input.txt").write_bytes(credential)
        raw["sources"][0].update(size=len(credential), sha256=hashlib.sha256(credential).hexdigest())
        work = self.root / "credential"
        result = stage(work, json.dumps(raw).encode())
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["Reason"], "archive_invalid")
        self.assertNotIn(credential, result.stdout + result.stderr)
        self.assertFalse(list(work.glob("lock-*.json")))

    def test_gc_protects_admitted_pending_and_recent_objects(self):
        from datetime import datetime, timezone
        now = datetime(2026,12,12,tzinfo=timezone.utc)
        def metadata(name, raw, n, updated="2026-12-01T00:00:00Z"):
            return dict(name=name,id=n,size=len(raw),digest="sha256:"+hashlib.sha256(raw).hexdigest(),
                        state="uploaded",updated_at=updated)
        inventory = {n:metadata(n,raw,i) for i,(n,raw) in enumerate(self.assets.items(),1)}
        orphan = "sha256-"+"c"*64
        pending = "sha256-"+"d"*64
        recent = "sha256-"+"e"*64
        inventory[orphan] = metadata(orphan,b"old",10)
        inventory[pending] = metadata(pending,b"pending",11)
        inventory[recent] = metadata(recent,b"recent",12,"2026-12-11T00:00:00Z")
        with self.writer_env():
            cleanup_orphans(inventory,self.root/"gc",now,[pending])
        self.assertEqual(self.deletes(), [["api", "--method", "DELETE", f"{archive.CAS_API}/assets/10"]])
        self.assertNotIn(orphan,inventory)
        self.assertIn(pending,inventory)
        self.assertIn(recent,inventory)
        self.assertTrue(set(self.assets)<=set(inventory))

    def test_gc_stops_if_admitted_manifest_is_corrupt(self):
        from datetime import datetime, timezone
        inventory = {self.name:dict(id=1,state="uploaded",size=2,digest="sha256:"+
                                  hashlib.sha256(b"{}").hexdigest())}
        (self.public_assets / self.name).write_bytes(b"{}")
        with self.writer_env(), self.assertRaises(ValueError):
            cleanup_orphans(inventory,self.root/"gc",datetime.now(timezone.utc))
        self.assertEqual(self.deletes(), [])

    def test_gc_fails_before_deleting_on_bad_reference_or_timestamp(self):
        from datetime import datetime, timezone
        now = datetime(2026, 12, 12, tzinfo=timezone.utc)
        orphan = "sha256-" + "c" * 64
        invalid = "sha256-" + "d" * 64
        def metadata(name, raw, n):
            return dict(name=name, id=n, size=len(raw),
                        digest="sha256:" + hashlib.sha256(raw).hexdigest(),
                        state="uploaded", updated_at="2026-12-05T00:00:00Z")
        for case in ("reference", "timestamp", "boundary"):
            with self.subTest(case=case):
                inventory = {orphan: metadata(orphan, b"old", 10)}
                inventory.update({n: metadata(n, raw, i) for i, (n, raw) in enumerate(self.assets.items(), 1)})
                if case == "reference":
                    inventory[object_name(self.row)]["digest"] = "sha256:" + "0" * 64
                elif case == "timestamp":
                    inventory[invalid] = dict(metadata(invalid, b"bad", 11), updated_at="not-a-time")
                with self.writer_env():
                    if case == "boundary":
                        cleanup_orphans(inventory, self.root / case, now)
                        self.assertEqual(self.deletes(), [["api", "--method", "DELETE", f"{archive.CAS_API}/assets/10"]])
                        self.assertNotIn(orphan, inventory)
                    else:
                        with self.assertRaisesRegex(ValueError, "referenced CAS asset|invalid Release CAS asset update time"):
                            cleanup_orphans(inventory, self.root / case, now)
                        self.assertEqual(self.deletes(), [])
                        self.assertIn(orphan, inventory)

    def test_gc_partial_delete_preserves_successful_prefix(self):
        from datetime import datetime, timezone
        names = ["sha256-" + c * 64 for c in "abc"]
        inventory = {name: dict(id=i, size=1, updated_at="2026-12-01T00:00:00Z")
                     for i, name in enumerate(names, 1)}
        with self.writer_env(FIXTURE_DELETE_FAIL="2"), self.assertRaisesRegex(ValueError, "gh transport failure"):
            cleanup_orphans(inventory, self.root / "gc", datetime(2026, 12, 12, tzinfo=timezone.utc))
        self.assertEqual(list(inventory), names[1:])
        self.assertEqual(self.deletes(), [["api", "--method", "DELETE", f"{archive.CAS_API}/assets/{i}"] for i in (1, 2)])

    def test_gc_missing_manifest_and_untrusted_context_do_not_delete(self):
        from datetime import datetime, timezone
        now = datetime(2026, 12, 12, tzinfo=timezone.utc)
        orphan = "sha256-" + "a" * 64
        inventory = {orphan: dict(id=1, size=1, updated_at="2026-12-01T00:00:00Z"),
                     self.name: dict(id=2, size=len(self.assets[self.name]))}
        (self.public_assets / self.name).unlink()
        with self.writer_env(GITHUB_EVENT_NAME="pull_request"), self.assertRaisesRegex(ValueError, "trusted main"):
            cleanup_orphans(inventory, self.root / "denied", now)
        self.assertFalse((self.root / "denied").exists())
        with self.writer_env(), self.assertRaises(SnapshotMissing):
            cleanup_orphans(inventory, self.root / "missing", now)
        self.assertEqual(self.deletes(), [])
        self.assertEqual(list(inventory), [orphan, self.name])
