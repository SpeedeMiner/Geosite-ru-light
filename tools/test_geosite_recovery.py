import hashlib
import json
import os
import shutil
from pathlib import Path
import stat
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import warnings
import zipfile

import geosite_input_archive as archive
import stage_geosite_rollback as rollback


def empty_store(store):
    for path in (store, store / "objects", store / "manifests"):
        path.mkdir(mode=0o700)


def pin(content):
    return {"size": len(content), "sha256": hashlib.sha256(content).hexdigest()}


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.tree = self.root / "tree"
        self.inputs = self.root / "inputs"
        self.inputs.mkdir()
        (self.tree / "data").mkdir(parents=True)
        (self.tree / "LICENSE").write_text("fixture license\n")
        (self.tree / "data/category-!ru").write_text("example.test\n")
        (self.inputs / "input.txt").write_text("full:host.example.test\n")

        def git(*args):
            return subprocess.check_output(["git", "-C", str(self.tree), *args], text=True).strip()
        git("init", "-q")
        git("add", ".")
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-qm", "fixture")
        rev = git("rev-parse", "HEAD")
        self.lock_path = self.root / "lock.json"
        self.lock = {"schema": 1, "domain_list_community": {
            "repository": "v2fly/domain-list-community", "revision": rev,
            "archive_tree_sha256": archive.data_digest(self.tree),
        }, "sources": [{
            "name": "fixture", "output": "input.txt", "repository": "test/fixture",
            "revision": rev, "url": f"https://raw.githubusercontent.com/test/fixture/{rev}/input.txt",
            "asset": None, **pin((self.inputs / "input.txt").read_bytes()),
        }]}
        self.lock_path.write_text(json.dumps(self.lock))
        self.bundle = self.root / "archive.zip"
        self.dest = self.root / "restored"

    def make_archive(self):
        archive.create(self.inputs, self.tree, self.bundle, self.lock_path)

    def rewrite_archive(self, name, data, duplicate=False):
        target = self.root / "changed.zip"
        with zipfile.ZipFile(self.bundle) as src, zipfile.ZipFile(target, "w") as out:
            for info in src.infolist():
                if duplicate or info.filename != name:
                    out.writestr(info, src.read(info))
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                out.writestr(info, data)
        return target

    def test_round_trip_and_repeatability(self):
        self.make_archive()
        other = self.root / "other.zip"
        archive.create(self.inputs, self.tree, other, self.lock_path)
        self.assertEqual(self.bundle.read_bytes(), other.read_bytes())
        archive.restore(self.bundle, self.dest, self.lock_path)
        self.assertEqual((self.dest / "inputs/input.txt").read_bytes(), (self.inputs / "input.txt").read_bytes())
        self.assertEqual((self.dest / "domain-list-community/data/category-!ru").read_bytes(), b"example.test\n")
        with self.assertRaisesRegex(ValueError, "already exists"):
            archive.restore(self.bundle, self.dest, self.lock_path)

    def test_archive_rejects_bad_payload_and_changed_tree(self):
        self.make_archive()
        for name, content, message in (
            ("inputs/input.txt", b"x" * self.lock["sources"][0]["size"], "payload SHA-256"),
            ("domain-list-community/data/category-!ru", b"other.example\n", "fingerprint"),
            (archive.LOCK_ENTRY, b"x" * self.lock_path.stat().st_size, "differs"),
        ):
            target = self.rewrite_archive(name, content)
            with self.assertRaisesRegex(ValueError, message):
                archive.restore(target, self.dest, self.lock_path)
            self.assertFalse(self.dest.exists())
            target.unlink()

    def test_archive_rejects_traversal_duplicate_and_size_limit(self):
        self.make_archive()
        for name, content, duplicate, message in (
            ("../escape", b"no", False, "unexpected"),
            ("inputs/input.txt", b"no", True, "duplicate"),
            ("domain-list-community/data/too-large", b"x" * (archive.MAX_DATA_BYTES + 1), False, "oversized"),
        ):
            target = self.rewrite_archive(name, content, duplicate)
            with self.assertRaisesRegex(ValueError, message):
                archive.restore(target, self.dest, self.lock_path)
            self.assertFalse(self.dest.exists())
            target.unlink()

    def test_archive_rejects_mismatched_local_header(self):
        self.make_archive()
        raw = self.bundle.read_bytes()
        # Change only the first local-header filename, not the central directory.
        self.assertEqual(raw[:4], b"PK\x03\x04")
        self.bundle.write_bytes(raw[:30] + b"X" + raw[31:])
        with self.assertRaisesRegex(ValueError, "local header name differs"):
            archive.restore(self.bundle, self.dest, self.lock_path)
        self.assertFalse(self.dest.exists())

    def test_archive_accepts_zip64_local_headers(self):
        self.make_archive()
        target = self.root / "zip64.zip"
        with zipfile.ZipFile(self.bundle) as src, zipfile.ZipFile(target, "w") as out:
            for info in src.infolist():
                content = src.read(info.filename)
                with out.open(info, "w", force_zip64=True) as entry:
                    entry.write(content)
        archive.restore(target, self.dest, self.lock_path)
        self.assertEqual((self.dest / "inputs/input.txt").read_bytes(),
                         (self.inputs / "input.txt").read_bytes())

    def test_create_does_not_leave_an_invalid_archive(self):
        path = self.inputs / "input.txt"
        path.write_bytes(b"x" * path.stat().st_size)
        with self.assertRaisesRegex(ValueError, "payload SHA-256"):
            self.make_archive()
        self.assertFalse(self.bundle.exists())


    def set_reviewed_cwd(self):
        from locked_geosite_inputs import LOCK
        old = Path.cwd()
        self.addCleanup(os.chdir, old)
        os.chdir(self.root)
        LOCK.parent.mkdir(exist_ok=True)
        LOCK.write_bytes(self.lock_path.read_bytes())
        return LOCK

    def resolve(self, **kwargs):
        from fetch_geosite_sources import Source
        from locked_geosite_inputs import prepare_reviewed
        config = [Source("fixture", "https://example.test/live", Path("input.txt"), 2)]
        # The resolver itself must not fall through to upstream. Disable all
        # Git transports so a failed fixture can never contact a live source.
        with patch.dict(os.environ, GIT_ALLOW_PROTOCOL=""):
            prepare_reviewed(self.lock, config, **kwargs)

    def assert_resolver_failure(self, row, method, reason, message, **kwargs):
        diagnostics = self.root / "resolve-diagnostics.jsonl"
        diagnostics.unlink(missing_ok=True)
        with patch.dict(os.environ, GEOSITE_INPUT_DIAGNOSTICS=str(diagnostics)):
            with self.assertRaisesRegex(ValueError, message):
                self.resolve(**kwargs)
        self.assertEqual([json.loads(line) for line in diagnostics.read_text().splitlines()], [
            dict(schema=1, mode="locked", source=row["name"], revision=row["revision"],
                 expected_digest=row["sha256"], fetch_method=method, failure_reason=reason)])

    def test_durable_snapshot_reproduces_deleted_upstream(self):
        self.make_archive()
        store = self.root / "durable"
        archive.ingest_store(self.bundle, store, self.lock_path)
        first = archive.store_size(store)
        archive.ingest_store(self.bundle, store, self.lock_path)
        self.assertEqual(first, archive.store_size(store))
        self.set_reviewed_cwd()
        self.resolve(store=store)
        self.assertEqual(Path("input.txt").read_bytes(), (self.inputs / "input.txt").read_bytes())
        archive.verify_data_tree(self.lock, Path("domain-list-community"))
        from locked_geosite_inputs import reviewed_tree_revision
        self.assertEqual(reviewed_tree_revision("locked"), self.lock["domain_list_community"]["revision"])
        manifest = json.loads(archive.store_manifest_path(store, self.lock_path).read_text())
        self.assertEqual(manifest["lock"], self.lock)
        self.assertEqual(manifest["entries"]["inputs/input.txt"], pin(Path("input.txt").read_bytes()))

    def test_store_writer_manifest_bytes_dedup_and_empty_tree_file(self):
        # A zero-length v2fly data entry is valid, unlike a source payload.
        (self.tree / "data/empty").touch()
        (self.tree / "data/duplicate").write_bytes((self.inputs / "input.txt").read_bytes())
        subprocess.run(["git", "-C", self.tree, "add", "data"], check=True)
        subprocess.run(["git", "-C", self.tree, "-c", "user.name=Fixture", "-c",
                        "user.email=fixture@example.test", "commit", "-qm", "extra"], check=True)
        self.lock["domain_list_community"].update(
            revision=subprocess.check_output(["git", "-C", self.tree, "rev-parse", "HEAD"], text=True).strip(),
            archive_tree_sha256=archive.data_digest(self.tree))
        self.lock_path.write_text(json.dumps(self.lock))
        self.make_archive()
        store = self.root / "durable"
        archive.ingest_store(self.bundle, store, self.lock_path)
        entries = {"inputs/input.txt": pin((self.inputs / "input.txt").read_bytes())}
        entries.update({name: pin(path.read_bytes()) for name, path in archive.data_paths(self.tree).items()})
        expected = dict(schema=1, lock_sha256=archive.file_sha(self.lock_path), lock=self.lock, entries=entries)
        manifest = archive.store_manifest_path(store, self.lock_path)
        self.assertEqual(manifest.read_bytes(), (json.dumps(expected, sort_keys=True, indent=2) + "\n").encode())
        self.assertEqual({p.name for p in (store / "objects").iterdir()}, {e["sha256"] for e in entries.values()})
        for path in [manifest, *(store / "objects").iterdir()]:
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        archive.restore_store(store, self.dest, self.lock_path)
        self.assertEqual((self.dest / "domain-list-community/data/empty").read_bytes(), b"")
        # Existing manifest/object corruption must not be repaired by overwriting it.
        manifest.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "manifest differs"):
            archive.ingest_store(self.bundle, store, self.lock_path)
        self.assertEqual(manifest.read_bytes(), b"{}")
        manifest.write_bytes((json.dumps(expected, sort_keys=True, indent=2) + "\n").encode())
        row = self.lock["sources"][0]
        obj = store / "objects" / row["sha256"]
        obj.write_bytes(b"x" * row["size"])
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            archive.ingest_store(self.bundle, store, self.lock_path)
        self.assertEqual(obj.read_bytes(), b"x" * row["size"])

    def test_store_writer_rejects_unprovisioned_and_unsafe_directories(self):
        self.make_archive()
        with self.assertRaisesRegex(ValueError, "parent is not provisioned"):
            archive.ingest_store(self.bundle, self.root / "missing" / "durable", self.lock_path)
        store = self.root / "durable"
        store.mkdir(mode=0o755)
        with self.assertRaisesRegex(ValueError, "private non-symlink directory"):
            archive.ingest_store(self.bundle, store, self.lock_path)
        store.rmdir()
        target = self.root / "target"
        target.mkdir(mode=0o700)
        store.symlink_to(target, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "private non-symlink directory"):
            archive.ingest_store(self.bundle, store, self.lock_path)
        self.assertEqual(list(target.iterdir()), [])

    def test_local_snapshot_precedes_store(self):
        self.make_archive()
        archive.restore(self.bundle, self.dest, self.lock_path)
        self.set_reviewed_cwd()
        # Present but invalid durable store must not be read when the local
        # snapshot is preferred and no independent readback is required.
        store = self.root / "durable"
        store.mkdir(mode=0o755)
        self.resolve(snapshot=self.dest, store=store)
        self.assertTrue(Path("input.txt").is_file())

    def test_missing_snapshot_and_deleted_upstream_fail_closed(self):
        from fetch_geosite_sources import Source
        from locked_geosite_inputs import prepare_reviewed
        self.set_reviewed_cwd()
        cache = Path(".geosite-source-cache/fixture")
        cache.mkdir(parents=True)
        (cache / "payload").write_bytes(b"not the reviewed bytes")
        config = [Source("fixture", "https://example.test/live", Path("input.txt"), 2)]
        store = self.root / "durable"
        empty_store(store)
        fake = self.root / "curl"
        fake.write_text('#!/bin/sh\nprintf 404\ncase "$*" in *api.github.com/repos/*) exit 0;; esac\nexit 22\n')
        fake.chmod(0o755)
        # Exercise real exact Git checkout against the local fixture, not the
        # network; the pinned payload fetch then fails via the curl stub.
        env = {"PATH": str(self.root) + os.pathsep + os.environ["PATH"],
               "GIT_ALLOW_PROTOCOL": "file", "GIT_CONFIG_COUNT": "1",
               "GIT_CONFIG_KEY_0": f"url.{self.tree.as_uri()}.insteadOf",
               "GIT_CONFIG_VALUE_0": "https://github.com/v2fly/domain-list-community.git"}
        with patch.dict(os.environ, env):
            with self.assertRaisesRegex(ValueError, "HTTP=404"):
                prepare_reviewed(self.lock, config, store=store)
        self.assertFalse(Path("input.txt").exists())
        self.assertEqual((cache / "payload").read_bytes(), b"not the reviewed bytes")

    def test_corrupt_durable_manifest_or_object_never_falls_through(self):
        self.make_archive()
        store = self.root / "durable"
        archive.ingest_store(self.bundle, store, self.lock_path)
        self.set_reviewed_cwd()
        manifest = archive.store_manifest_path(store, self.lock_path)
        valid = manifest.read_bytes()
        manifest.write_text("{}")
        with self.assertRaisesRegex(ValueError, "manifest lock mismatch"):
            self.resolve(store=store)
        manifest.write_bytes(valid)
        row = self.lock["sources"][0]
        (store / "objects" / row["sha256"]).write_bytes(b"x" * row["size"])
        self.assert_resolver_failure(row, "durable_storage", "checksum_mismatch", "SHA-256 mismatch", store=store)
        self.assertFalse(Path("input.txt").exists())
        (store / "objects" / row["sha256"]).unlink()
        self.assert_resolver_failure(row, "durable_storage", "archive_invalid", "missing durable object", store=store)

    def test_store_readback_rejects_noncanonical_and_unsafe_inventory(self):
        from fetch_geosite_sources import SnapshotMissing, SnapshotIntegrityError
        self.make_archive()
        store = self.root / "durable"
        with self.assertRaises(SnapshotMissing):
            archive.restore_store(store, self.dest, self.lock_path)
        empty_store(store)
        with self.assertRaises(SnapshotMissing):
            archive.restore_store(store, self.dest, self.lock_path)
        archive.ingest_store(self.bundle, store, self.lock_path)
        manifest = archive.store_manifest_path(store, self.lock_path)
        valid = manifest.read_bytes()
        def change(edit):
            m = json.loads(valid)
            edit(m["entries"])
            return (json.dumps(m, sort_keys=True, indent=2) + "\n").encode()
        row = self.lock["sources"][0]
        for raw, reason in (
            (valid + b"\n", "noncanonical"),
            (change(lambda e: e.pop("inputs/input.txt")), "missing durable manifest entry"),
            (change(lambda e: e.update({"domain-list-community/data/../escape": pin(b"x")})), "unexpected durable entry"),
            (change(lambda e: e["inputs/input.txt"].update(size=True)), "invalid durable entry identity"),
            (change(lambda e: e["inputs/input.txt"].update(sha256="0"*64)), "payload mismatch"),
            (change(lambda e: e.update({"domain-list-community/data/oversized": {"size": 17*1024*1024, "sha256": "0"*64}})), "oversized durable v2fly tree"),
        ):
            with self.subTest(reason=reason):
                manifest.write_bytes(raw)
                with self.assertRaisesRegex(ValueError, reason):
                    archive.restore_store(store, self.dest, self.lock_path)
                self.assertFalse(self.dest.exists())
        manifest.write_bytes(valid)
        obj = store / "objects" / row["sha256"]
        moved = self.root / "moved"
        obj.rename(moved)
        obj.symlink_to(moved)
        with self.assertRaises(SnapshotIntegrityError) as caught:
            archive.restore_store(store, self.dest, self.lock_path)
        self.assertEqual(caught.exception.row, row)
        self.assertEqual(caught.exception.reason, "archive_invalid")
        self.assertFalse(self.dest.exists())
        obj.unlink()
        moved.rename(obj)
        archive.restore_store(store, self.dest, self.lock_path)
        with self.assertRaisesRegex(ValueError, "already exists"):
            archive.restore_store(store, self.dest, self.lock_path)
        self.assertEqual((self.dest / "inputs/input.txt").read_bytes(), (self.inputs / "input.txt").read_bytes())

    def test_present_snapshot_wrong_digest_is_fatal(self):
        self.make_archive()
        archive.restore(self.bundle, self.dest, self.lock_path)
        row = self.lock["sources"][0]
        (self.dest / "inputs/input.txt").write_bytes(b"x" * row["size"])
        self.set_reviewed_cwd()
        self.assert_resolver_failure(row, "local_snapshot", "checksum_mismatch", "SHA-256 mismatch",
                                     snapshot=self.dest, store=self.root / "durable")
        self.assertFalse(Path("input.txt").exists())

    def test_new_lock_needs_durable_readback_even_with_local_snapshot(self):
        self.make_archive()
        archive.restore(self.bundle, self.dest, self.lock_path)
        self.set_reviewed_cwd()
        with self.assertRaisesRegex(ValueError, "requires durable snapshot"):
            self.resolve(snapshot=self.dest, require_durable=True)
        store = self.root / "durable"
        empty_store(store)
        with self.assertRaisesRegex(FileNotFoundError, "durable snapshot missing"):
            self.resolve(snapshot=self.dest, store=store, require_durable=True)
        self.assertFalse(Path("input.txt").exists())
        # A valid durable readback is required even when local bytes exist;
        # after that readback the local snapshot remains the preferred source.
        archive.ingest_store(self.bundle, store, self.lock_path)
        self.resolve(snapshot=self.dest, store=store, require_durable=True)
        self.assertEqual(Path("input.txt").read_bytes(), (self.inputs / "input.txt").read_bytes())
        self.assertEqual(Path("geosite_RU_inputs.json").read_bytes(),
                         (json.dumps(self.lock, indent=2) + "\n").encode())

    def test_credential_signature_is_rejected_without_exposing_value(self):
        raw = b"example.test\n-----BEGIN PRIVATE KEY-----\nfixture-only\n"
        (self.inputs/"input.txt").write_bytes(raw)
        self.lock["sources"][0].update(pin(raw))
        self.lock_path.write_text(json.dumps(self.lock))
        self.make_archive()
        store = self.root/"durable"
        with self.assertRaisesRegex(ValueError, "credential signature") as caught:
            archive.ingest_store(self.bundle, store, self.lock_path)
        self.assertNotIn("fixture-only", str(caught.exception))
        self.assertEqual(list((store/"objects").iterdir()), [])
        self.assertFalse(archive.store_manifest_path(store,self.lock_path).exists())

    def test_pending_crash_files_count_towards_store_cap(self):
        self.make_archive()
        store = self.root/"durable"
        empty_store(store)
        # Sparse file exercises the real fixed Go capacity without allocating 2 GiB.
        with (store/"objects/.pending-fixture").open("wb") as stream:
            stream.truncate(archive.STORE_MAX_BYTES)
        with self.assertRaisesRegex(ValueError, "capacity"):
            archive.ingest_store(self.bundle, store, self.lock_path)
        self.assertEqual(archive.store_size(store), archive.STORE_MAX_BYTES)
        self.assertFalse(archive.store_manifest_path(store,self.lock_path).exists())

    def test_store_rejects_extra_manifest_metadata(self):
        self.make_archive()
        store = self.root / "durable"
        self.lock["sources"][0]["unexpected"] = "fixture-only"
        self.lock_path.write_text(json.dumps(self.lock))
        with self.assertRaisesRegex(ValueError, "unexpected source lock fields"):
            archive.ingest_store(self.bundle, store, self.lock_path)
        self.assertFalse(store.exists())

    def test_git_fetch_failure_distinguishes_missing_revision_from_repository(self):
        self.set_reviewed_cwd()
        fake_bin = self.root / "bin"
        fake_bin.mkdir()
        git = fake_bin / "git"
        git.write_text('#!/bin/sh\ncase "$*" in *fetch*) exit 128;; *) exit 0;; esac\n')
        git.chmod(0o755)
        curl = fake_bin / "curl"
        curl.write_text('#!/bin/sh\ncase "$*" in *commits/*) printf "%s" "$FIXTURE_HTTP_STATUS";; *) printf "%s" "$FIXTURE_REPO_STATUS";; esac\n')
        curl.chmod(0o755)
        from locked_geosite_inputs import locked_cli
        locked_cli()
        diagnostics = self.root / "git-diagnostics.jsonl"
        for status, repo, reason in ((0, 200, "network_failure"), (404, 200, "http_404"),
                                     (503, 200, "http_failure"), (404, 404, "upstream_unavailable")):
            diagnostics.unlink(missing_ok=True)
            env = {"PATH": str(fake_bin) + os.pathsep + os.environ["PATH"],
                   "FIXTURE_HTTP_STATUS": f"{status:03d}", "FIXTURE_REPO_STATUS": str(repo),
                   "GEOSITE_INPUT_DIAGNOSTICS": str(diagnostics)}
            with patch.dict(os.environ, env):
                with self.assertRaisesRegex(ValueError, f"exit=128 HTTP={status}"):
                    self.resolve()
            rows = [json.loads(line) for line in diagnostics.read_text().splitlines()]
            self.assertEqual([(r["fetch_method"], r["failure_reason"]) for r in rows],
                             [("durable_storage", "snapshot_missing"), ("pinned_upstream", reason)])
            self.assertFalse(Path("input.txt").exists())
            self.assertFalse(Path("domain-list-community").exists())

    def test_corrupt_archive_no_manifest(self):
        self.make_archive()
        store = self.root / "durable"
        broken = self.root / "broken.zip"
        broken.write_bytes(b"not a zip")
        with self.assertRaisesRegex(ValueError, "not a valid zip file"):
            archive.ingest_store(broken, store, self.lock_path)
        self.assertFalse(archive.store_manifest_path(store, self.lock_path).exists())

    def test_durable_snapshot_does_not_make_live_lkg_fresh(self):
        from fetch_geosite_sources import Source
        from locked_geosite_inputs import locked_cli
        import time
        self.make_archive()
        store = self.root / "durable"
        archive.ingest_store(self.bundle, store, self.lock_path)
        self.set_reviewed_cwd()
        self.resolve(store=store)
        source = Source("fixture", "https://example.test/live", Path("live.txt"), 2)
        cache = Path(".geosite-source-cache/fixture")
        cache.mkdir(parents=True)
        payload = cache / "payload"
        payload.write_bytes(b"old live bytes")
        checksum = archive.file_sha(payload)
        self.assertNotEqual(checksum, self.lock["sources"][0]["sha256"])
        (cache / "metadata.json").write_text(json.dumps(dict(url=source.url, sha256=checksum,
                                                              fetched_at=int(time.time()))))
        Path("local.txt").touch()
        fake_bin = self.root / "bin"
        fake_bin.mkdir()
        curl = fake_bin / "curl"
        curl.write_text("#!/bin/sh\nprintf 503\nexit 22\n")
        curl.chmod(0o755)
        env = dict(LOCAL_RU_INPUT_FILE="local.txt", LOCAL_BLOCK_INPUT_FILE="local.txt",
                   GEOSITE_SHA_URL="https://example.test/sum", GITHUB_OUTPUT=str(self.root/"output"),
                   GEOSITE_DURABLE_INPUT_DIR=str(store), PATH=str(fake_bin) + os.pathsep + os.environ["PATH"])
        row = self.lock["sources"][0]
        config = dict(Sources=[dict(Name=source.name, URL=source.url, Output=str(source.output),
                                    Tier=source.tier, Repository=row["repository"],
                                    Revision=row["revision"], SHA256=row["sha256"])],
                      RunetSHAURL=env["GEOSITE_SHA_URL"])
        with patch.dict(os.environ, env):
            subprocess.run([locked_cli()[1], "source-fetch"], input=json.dumps(config),
                           text=True, check=True)
        self.assertEqual(source.output.read_bytes(), b"old live bytes")
        self.assertIn("fixture\t2\tfallback\t" + checksum, Path("geosite_RU_source_fetch.tsv").read_text())
        self.assertIn("all_tier2_fresh=false", Path("output").read_text())


class RollbackTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.src = self.root / "files"
        self.src.mkdir()
        self.dest = self.root / "restored"
        self.dat = b"GeoSite fixture"
        check = f'{pin(self.dat)["sha256"]}  {rollback.DAT}\n'.encode()
        self.content = {n: b"text fixture" for n in rollback.NAMES}
        self.content.update({rollback.DAT: self.dat, rollback.CHECK: check})
        for name, content in self.content.items():
            (self.src / name).write_bytes(content)
        self.registry = self.root / "registry.json"
        self.release = {"commit": "a" * 40, "assets": {n: pin(c) for n, c in self.content.items()}}
        self.write_registry()

    def write_registry(self):
        self.registry.write_text(json.dumps({"schema": 1, "repository": rollback.REPO,
                                             "releases": {"v1.2": self.release}}))

    def stage(self, tag="v1.2", source=True, download=None):
        def no_network(*args, **kwargs):
            self.fail("offline stage attempted network access")
        return rollback.stage_release(tag, self.dest, self.src if source else None, self.registry,
                                      download or no_network)

    def test_stages_offline_and_preserves_existing_output(self):
        self.assertEqual(self.stage(), self.release)
        self.assertEqual({p.name: p.read_bytes() for p in self.dest.iterdir()}, self.content)
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.stage()

    def test_accepts_only_registered_numbered_urls_and_caps_download(self):
        def download(url, dest, *, max_size):
            self.assertEqual(url, f"https://github.com/{rollback.REPO}/releases/download/v1.2/{dest.name}")
            self.assertEqual(max_size, len(self.content[dest.name]))
            dest.write_bytes(self.content[dest.name])
        self.stage(source=False, download=download)

    def test_rejects_rolling_tag_and_unknown_numbered_tag(self):
        for tag, reason in [("latest-optimized", "numbered"), ("v0.1", "not in")]:
            with self.assertRaisesRegex(ValueError, reason):
                self.stage(tag)
        self.assertFalse(self.dest.exists())

    def test_rejects_tamper_or_partial_assets_without_publishing_output(self):
        (self.src / rollback.NAMES[-1]).unlink()
        with self.assertRaisesRegex(ValueError, "local asset"):
            self.stage()
        self.assertFalse(self.dest.exists())
        (self.src / rollback.DAT).write_bytes(b"x" * len(self.dat))
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            self.stage()
        self.assertFalse(self.dest.exists())

    def test_rejects_inconsistent_sidecar_even_if_it_matches_its_pin(self):
        bogus = b"0" * 64 + b"  geosite_RU.dat\n"
        (self.src / rollback.CHECK).write_bytes(bogus)
        self.release["assets"][rollback.CHECK] = pin(bogus)
        self.write_registry()
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            self.stage()
        self.assertFalse(self.dest.exists())


if __name__ == "__main__":
    unittest.main()
