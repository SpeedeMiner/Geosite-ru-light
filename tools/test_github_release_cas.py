"""Isolated transport tests; no credentials or real GitHub requests."""
import hashlib
import json
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zipfile

import github_release_cas as cas
import geosite_input_archive as archive
from locked_geosite_inputs import SnapshotMissing, SnapshotIntegrityError, locked_cli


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
                archive.write_entry(z, name, path)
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
        self.tree_entry = cas.identity(pack)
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
assert args[args.index("--proto-redir") + 1] == "=https"
assert "--header" not in args and "-H" not in args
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

    def sync_assets(self):
        for path in self.public_assets.iterdir():
            path.unlink()
        for name, raw in self.assets.items():
            (self.public_assets / name).write_bytes(raw)

    def restore(self):
        self.sync_assets()
        cas.restore_release(self.dest, self.lock)

    def test_manifest_validation_shared_by_writer_and_gc(self):
        import copy

        raw = self.assets[self.name]
        self.assertEqual(parse_manifest(raw, self.name), self.manifest)
        self.assertEqual(parse_manifest(raw, self.name, self.lock), self.manifest)
        for field, value in (("schema", True), ("schema", 1.0),
                             ("lock_sha256", "c" * 64), ("sources", {}),
                             ("sources", {"../bad.txt": self.manifest["tree"]}),
                             ("tree", {"size": True, "sha256": "a" * 64}),
                             ("tree", {"size": cas.MAX_PACK + 1, "sha256": "a" * 64})):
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

    def test_writer_rejects_pr_and_non_main(self):
        env = dict(GITHUB_ACTIONS="true", GITHUB_REPOSITORY=cas.REPO,
                   GITHUB_REF="refs/heads/main", GITHUB_EVENT_NAME="workflow_dispatch",
                   GITHUB_WORKFLOW_REF=cas.WORKFLOW, GH_TOKEN="fixture")
        cas.require_writer(env)
        for key, value in (("GITHUB_EVENT_NAME","pull_request"), ("GITHUB_REF","refs/heads/feature"),
                           ("GITHUB_WORKFLOW_REF","other"), ("GH_TOKEN","")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                cas.require_writer(dict(env, **{key:value}))
        with patch.dict("os.environ", dict(env, GITHUB_EVENT_NAME="pull_request"), clear=True):
            with patch.object(cas, "gh") as gh, self.assertRaises(ValueError):
                cas.upload_snapshot(self.dest, self.lock)
            gh.assert_not_called()

    def test_release_inventory_through_go_cli(self):
        release = dict(tag_name=cas.TAG, draft=False, prerelease=True, id=123)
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
        env = dict(GITHUB_ACTIONS="true", GITHUB_REPOSITORY=cas.REPO,
                   GITHUB_REF="refs/heads/main", GITHUB_EVENT_NAME="workflow_dispatch",
                   GITHUB_WORKFLOW_REF=cas.WORKFLOW, GH_TOKEN="fixture")
        with patch.dict(os.environ, env):
            self.assertEqual(list(cas.release_inventory().items()),
                             [(first["name"], first), (second["name"], second)])
            pages.write_text(json.dumps([[]]))
            self.assertEqual(cas.release_inventory(), {})
            pages.write_text(json.dumps([[first], [first]]))
            with self.assertRaisesRegex(ValueError, "unexpected CAS asset inventory"):
                cas.release_inventory()
            metadata.write_text(json.dumps(dict(release, draft=True)))
            with self.assertRaisesRegex(ValueError, "unexpected CAS release metadata"):
                cas.release_inventory()
            with patch.dict(os.environ, GITHUB_EVENT_NAME="pull_request"):
                with self.assertRaisesRegex(ValueError, "trusted main"):
                    cas.release_inventory()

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
        uploaded = {}
        calls = []
        def gh(*args):
            self.assertEqual(args[:3], ("release","upload",cas.TAG))
            path = Path(args[3])
            self.assertNotIn(path.name, uploaded)
            uploaded[path.name] = path.read_bytes()
            (self.public_assets / path.name).write_bytes(uploaded[path.name])
            calls.append(path.name)
        def fetch(name, dest, limit):
            dest.write_bytes(uploaded[name])
        with patch.object(cas,"require_writer"), patch.object(cas,"public_http_status",return_value=200), \
             patch.object(cas,"release_inventory") as inventory, patch.object(cas,"gh",side_effect=gh), \
             patch.object(cas,"public_fetch",side_effect=fetch):
            # A recent orphan cannot be collected to make room. Exercise the
            # production capacity limit without creating a multi-GiB fixture.
            orphan = "sha256-" + "c" * 64
            inventory.return_value = {orphan: dict(id=1, size=archive.STORE_MAX_BYTES,
                state="uploaded", digest="sha256:" + "c" * 64,
                updated_at="2999-01-01T00:00:00Z")}
            with self.assertRaisesRegex(ValueError,"capacity"):
                cas.upload_snapshot(self.dest,self.lock)
            self.assertEqual(calls,[])
            # A reused object is not uploaded again, but must be read back.
            name = object_name(self.row)
            raw = self.assets[name]
            inventory.return_value = {name: dict(id=2, size=len(raw), state="uploaded",
                digest="sha256:" + "0" * 64, updated_at="2999-01-01T00:00:00Z")}
            with self.assertRaisesRegex(ValueError, "refusing overwrite"):
                cas.upload_snapshot(self.dest,self.lock)
            self.assertEqual(calls, [])
            inventory.return_value[name]["digest"] = "sha256:" + hashlib.sha256(raw).hexdigest()
            (self.public_assets / name).write_bytes(raw)
            uploaded[name] = raw
            cas.upload_snapshot(self.dest,self.lock)
            self.assertNotIn(name, calls)
        self.assertEqual(set(uploaded),set(self.assets))
        self.assertEqual(calls[-1],self.name)
        self.assertEqual(uploaded,self.assets)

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
        def get(name, dest):
            raw = self.assets[name]
            dest.write_bytes(raw)
            return raw
        with patch.object(cas,"fetch_manifest",side_effect=get), patch.object(cas,"gh") as gh:
            cas.cleanup_orphans(inventory,self.root/"gc",now,[pending])
            gh.assert_called_once_with("api","--method","DELETE",f"{cas.API}/assets/10")
        self.assertNotIn(orphan,inventory)
        self.assertIn(pending,inventory)
        self.assertIn(recent,inventory)
        self.assertTrue(set(self.assets)<=set(inventory))

    def test_gc_stops_if_admitted_manifest_is_corrupt(self):
        from datetime import datetime, timezone
        inventory = {self.name:dict(id=1,state="uploaded",size=2,digest="sha256:"+
                                  hashlib.sha256(b"{}").hexdigest())}
        def get(name,dest):
            dest.write_bytes(b"{}")
            return b"{}"
        with patch.object(cas,"fetch_manifest",side_effect=get), patch.object(cas,"gh") as gh:
            with self.assertRaises(ValueError):
                cas.cleanup_orphans(inventory,self.root/"gc",datetime.now(timezone.utc))
            gh.assert_not_called()

    def test_gc_fails_before_deleting_on_bad_reference_or_timestamp(self):
        from datetime import datetime, timezone
        now = datetime(2026, 12, 12, tzinfo=timezone.utc)
        orphan = "sha256-" + "c" * 64
        invalid = "sha256-" + "d" * 64
        def metadata(name, raw, n):
            return dict(name=name, id=n, size=len(raw),
                        digest="sha256:" + hashlib.sha256(raw).hexdigest(),
                        state="uploaded", updated_at="2026-12-05T00:00:00Z")
        def get(name, dest):
            dest.write_bytes(self.assets[name])
            return self.assets[name]
        for case in ("reference", "timestamp", "boundary"):
            with self.subTest(case=case):
                inventory = {orphan: metadata(orphan, b"old", 10)}
                inventory.update({n: metadata(n, raw, i) for i, (n, raw) in enumerate(self.assets.items(), 1)})
                if case == "reference":
                    inventory[object_name(self.row)]["digest"] = "sha256:" + "0" * 64
                elif case == "timestamp":
                    inventory[invalid] = dict(metadata(invalid, b"bad", 11), updated_at="not-a-time")
                with patch.object(cas, "fetch_manifest", side_effect=get), patch.object(cas, "gh") as gh:
                    if case == "boundary":
                        cas.cleanup_orphans(inventory, self.root / case, now)
                        gh.assert_called_once_with("api", "--method", "DELETE", f"{cas.API}/assets/10")
                        self.assertNotIn(orphan, inventory)
                    else:
                        with self.assertRaisesRegex(ValueError, "referenced CAS asset|invalid Release CAS asset update time"):
                            cas.cleanup_orphans(inventory, self.root / case, now)
                        gh.assert_not_called()
                        self.assertIn(orphan, inventory)
