"""Isolated transport tests; no credentials or real GitHub requests."""
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zipfile

import github_release_cas as cas
import geosite_input_archive as archive
from fetch_geosite_sources import TransferError
from locked_geosite_inputs import SnapshotMissing, SnapshotIntegrityError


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
        self.name = cas.manifest_name(self.lock)
        self.manifest = dict(schema=1, lock_sha256=archive.file_sha(self.lock),
                             sources={"input.txt": entry}, tree=self.tree_entry)
        self.assets = {self.name: cas.canonical(self.manifest),
                       cas.object_name(entry): raw, cas.object_name(self.tree_entry): pack.read_bytes()}
        self.dest = self.root / "restored"

    def fetch(self, name, dest, limit):
        if name not in self.assets:
            raise TransferError(22, 404)
        dest.write_bytes(self.assets[name])

    def restore(self):
        cas.restore_release(self.dest, self.lock, fetch=self.fetch)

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
        del self.assets[cas.object_name(self.row)]
        with self.assertRaises(SnapshotIntegrityError):
            self.restore()
        self.assertFalse(self.dest.exists())

    def test_wrong_size_or_digest_is_fatal(self):
        name = cas.object_name(self.row)
        for raw in (b"x", b"x"*self.row["size"]):
            with self.subTest(raw=raw):
                self.assets[name] = raw
                with self.assertRaises(SnapshotIntegrityError):
                    self.restore()
                self.assertFalse(self.dest.exists())

    def test_manifest_cannot_override_reviewed_pin(self):
        self.manifest["sources"]["input.txt"]["sha256"] = "0"*64
        self.assets[self.name] = cas.canonical(self.manifest)
        with self.assertRaisesRegex(ValueError, "source identity mismatch"):
            self.restore()
        self.assertFalse(self.dest.exists())

    def test_tree_pack_hash_is_checked(self):
        self.assets[cas.object_name(self.tree_entry)] = b"x"*self.tree_entry["size"]
        with self.assertRaises(SnapshotIntegrityError):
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

    def test_resolver_requires_release_readback_and_rejects_corruption(self):
        import os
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
        def no_upstream(*args, **kwargs):
            self.fail("must not fall back to upstream")
        for error, durable in ((SnapshotMissing("missing"), True),
                               (SnapshotIntegrityError(self.row,"checksum_mismatch","bad"), False)):
            with patch.object(cas, "restore_release", side_effect=error), self.assertRaises(type(error)):
                prepare_reviewed(lock, offline_sources(lock), release=True,
                                 require_durable=durable, checkout=no_upstream, download=no_upstream)
        real_restore = cas.restore_release
        with patch.object(cas, "restore_release", side_effect=lambda dest: real_restore(dest, self.lock, fetch=self.fetch)):
            prepare_reviewed(lock, offline_sources(lock), release=True, require_durable=True,
                             checkout=no_upstream, download=no_upstream)
        self.assertEqual(Path("input.txt").read_bytes(), b"full:example.test\n")
