"""Toolkit admission tests, without VPN sessions or privileged execution."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import weekly_vpn_toolkit as kit


class ToolkitTests(unittest.TestCase):
    def setUp(self):
        temp=TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.context={"GITHUB_SHA":"a"*40,"GITHUB_RUN_ID":"123","GITHUB_RUN_ATTEMPT":"1",
                      "GITHUB_EVENT_NAME":"schedule","pins":kit.PINS,"platform":"linux-amd64"}
        for name in kit.FILES:
            p=self.root/name
            p.write_bytes(name.encode())
            p.chmod(0o600)
        (self.root/"wheelhouse").mkdir()
        self.wheel=self.root/"wheelhouse"/"fixture-1.0-py3-none-any.whl"
        self.wheel.write_bytes(b"fixture wheel")
        self.context_mock=patch.object(kit,"context",return_value=self.context)
        self.context_mock.start()
        self.addCleanup(self.context_mock.stop)
        self.sha=kit.create(self.root)

    def test_verified_roundtrip(self):
        kit.verify(self.root,self.sha)
        self.assertEqual((self.root/"utls-probe").stat().st_mode & 0o777,0o700)
        self.assertEqual((self.root/"vpn-inventory").stat().st_mode & 0o777,0o700)

    def test_modified_bytes_rejected_before_execution(self):
        (self.root/"inventory.tsv").write_bytes(b"tamper")
        with self.assertRaisesRegex(ValueError,"bytes mismatch"):
            kit.verify(self.root,self.sha)
        self.assertEqual((self.root/"utls-probe").stat().st_mode & 0o111,0)

    def test_wrong_run_attempt_rejected(self):
        with patch.object(kit,"context",return_value=dict(self.context,GITHUB_RUN_ATTEMPT="2")):
            with self.assertRaisesRegex(ValueError,"source mismatch"):
                kit.verify(self.root,self.sha)

    def test_missing_wrong_digest_and_extra_file_rejected(self):
        for bad in (None,"b"*64):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                kit.verify(self.root,bad)
        (self.root/"unexpected").touch()
        with self.assertRaisesRegex(ValueError,"unexpected toolkit contents"):
            kit.verify(self.root,self.sha)

    def test_symlink_and_resealed_manifest_rejected(self):
        p=self.root/"utls-probe"
        p.unlink()
        p.symlink_to("vpn-inventory")
        with self.assertRaisesRegex(ValueError,"invalid toolkit file"):
            kit.verify(self.root,self.sha)
        p.unlink()
        p.write_bytes(b"utls-probe")
        m=self.root/"manifest.json"
        record=json.loads(m.read_bytes())
        record["context"]["GITHUB_RUN_ID"]="999"
        m.write_bytes(kit.canonical(record))
        with self.assertRaisesRegex(ValueError,"manifest digest mismatch"):
            kit.verify(self.root,self.sha)


    def test_changed_wheel_rejected_before_permission_change(self):
        self.wheel.write_bytes(b"changed wheel")
        with self.assertRaisesRegex(ValueError,"bytes mismatch"):
            kit.verify(self.root,self.sha)
        self.assertEqual((self.root/"utls-probe").stat().st_mode & 0o111,0)

    def test_wheelhouse_rejects_extra_nonwheel_and_symlink(self):
        extra=self.wheel.parent/"requirements.txt"
        extra.write_text("fixture")
        with self.assertRaisesRegex(ValueError,"unexpected wheelhouse file"):
            kit.verify(self.root,self.sha)
        extra.unlink()
        self.wheel.unlink()
        self.wheel.symlink_to("../inventory.tsv")
        with self.assertRaisesRegex(ValueError,"invalid toolkit file"):
            kit.verify(self.root,self.sha)

    def test_wrong_python_environment_rejected(self):
        with patch.object(kit,"context",return_value=dict(self.context,python={"abi":"cpython-313"})):
            with self.assertRaisesRegex(ValueError,"source mismatch"):
                kit.verify(self.root,self.sha)

    def test_changed_parking_registry_rejected(self):
        self.context["parking_registry"]={"sha256":"b"*64,"size":100}
        with self.assertRaisesRegex(ValueError,"source mismatch"):
            kit.verify(self.root,self.sha)
        self.assertEqual((self.root/"utls-probe").stat().st_mode & 0o111,0)

    def test_native_delta_is_bound_and_only_explicitly_executable(self):
        import os, sys, sysconfig
        self.context.update(go="1.26.10",requirements=kit.identity(kit.REQUIREMENTS),
            python=dict(implementation=sys.implementation.name,version=list(sys.version_info[:3]),
                        abi=sys.implementation.cache_tag,platform=sysconfig.get_platform()),
            psl_snapshot=kit.identity(kit.PSL_SNAPSHOT),psl_license=kit.identity(kit.PSL_LICENSE),
            parking_registry=kit.identity(Path("data/parking-fingerprints.json")),
            parking_matcher=kit.identity(Path("tools/parking_fingerprints.py")))
        (self.root/"manifest.json").unlink()
        digest=kit.create(self.root)
        env={k:self.context[k] for k in ("GITHUB_SHA","GITHUB_RUN_ID","GITHUB_RUN_ATTEMPT","GITHUB_EVENT_NAME")}
        with patch.dict(os.environ,env),patch.object(kit,"revision",return_value=env["GITHUB_SHA"]), \
                patch.object(kit.platform,"system",return_value="Linux"),patch.object(kit.platform,"machine",return_value="x86_64"):
            delta=self.root/"geosite-delta"
            kit.verify_wheelhouse(self.root,digest)
            self.assertEqual(delta.stat().st_mode & 0o111,0)
            delta.write_bytes(b"tamper")
            with self.assertRaisesRegex(ValueError,"bytes mismatch"):
                kit.verify_wheelhouse(self.root,digest,execute_delta=True)
            self.assertEqual(delta.stat().st_mode & 0o111,0)
            delta.write_bytes(b"geosite-delta")
            kit.verify_wheelhouse(self.root,digest,execute_delta=True)
            self.assertEqual(delta.stat().st_mode & 0o777,0o700)
            self.assertEqual((self.root/"utls-probe").stat().st_mode & 0o111,0)


    def test_pinned_psl_and_license_are_verified_before_native_execution(self):
        import hashlib, os, sys, sysconfig
        with TemporaryDirectory() as d:
            d=Path(d)
            snapshot=d/"psl.dat"; snapshot.write_bytes(b"pinned snapshot")
            license_file=d/"LICENSE"; license_file.write_bytes(b"MPL-2.0")
            digest=hashlib.sha256(snapshot.read_bytes()).hexdigest()
            self.context.update(go="1.26.10",requirements=kit.identity(kit.REQUIREMENTS),
                psl_snapshot=kit.identity(snapshot),psl_license=kit.identity(license_file),
                python=dict(implementation=sys.implementation.name,version=list(sys.version_info[:3]),
                            abi=sys.implementation.cache_tag,platform=sysconfig.get_platform()),
                parking_registry=kit.identity(Path("data/parking-fingerprints.json")),
                parking_matcher=kit.identity(Path("tools/parking_fingerprints.py")))
            (self.root/"manifest.json").unlink()
            sealed=kit.create(self.root)
            env={k:self.context[k] for k in ("GITHUB_SHA","GITHUB_RUN_ID","GITHUB_RUN_ATTEMPT","GITHUB_EVENT_NAME")}
            with patch.object(kit,"PSL_SNAPSHOT",snapshot),patch.object(kit,"PSL_LICENSE",license_file), \
                 patch.object(kit,"PSL_SHA256",digest),patch.object(kit,"PSL_LICENSE_SHA256",hashlib.sha256(b"MPL-2.0").hexdigest()),patch.dict(os.environ,env), \
                 patch.object(kit,"revision",return_value=env["GITHUB_SHA"]), \
                 patch.object(kit.platform,"system",return_value="Linux"),patch.object(kit.platform,"machine",return_value="x86_64"):
                delta=self.root/"geosite-delta"
                kit.verify_wheelhouse(self.root,sealed)
                self.assertEqual(delta.stat().st_mode & 0o111,0)
                snapshot.write_bytes(b"tampered snapshot")
                with self.assertRaisesRegex(ValueError,"PSL snapshot or license mismatch"):
                    kit.verify_wheelhouse(self.root,sealed,execute_delta=True)
                self.assertEqual(delta.stat().st_mode & 0o111,0)
                snapshot.write_bytes(b"pinned snapshot")
                license_file.write_bytes(b"tampered license")
                with self.assertRaisesRegex(ValueError,"PSL snapshot or license mismatch"):
                    kit.verify_wheelhouse(self.root,sealed,execute_delta=True)
                self.assertEqual(delta.stat().st_mode & 0o111,0)
