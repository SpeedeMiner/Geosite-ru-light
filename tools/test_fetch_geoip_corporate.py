import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import subprocess

from fetch_geoip_corporate import REPO, NAMES, select_tag, release_assets, fetch, api, download

class GeoIPCorporateFetchTest(unittest.TestCase):
    def test_version_order(self):
        refs = [{"ref": "refs/tags/latest-geoip-client-v" + version}
                for version in ("39", "41", "42", "100", "999-beta")]
        self.assertEqual(select_tag(refs), "latest-geoip-client-v100")
        with self.assertRaises(ValueError):
            select_tag(refs[:1])

    def fixture(self):
        tag = "latest-geoip-client-v42"
        data = {
            "geoip_RU_company_asn_core_bgp_prefixes.txt": b"8.8.8.0/24 # AS100\n",
            "geoip_RU_company_asn_policy.tsv":
                ("ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\n" +
                 "".join(f"AS{i}\tCORE_CORPORATE\tGroup\tNote\n" for i in range(100, 111))).encode(),
        }
        release = dict(tag_name=tag, draft=False, prerelease=False, id=42,
                       assets=[dict(name=name, id=i+1, size=len(payload),
                                    digest="sha256:" + hashlib.sha256(payload).hexdigest(),
                                    browser_download_url=f"https://github.com/{REPO}/releases/download/{tag}/{name}")
                               for i,(name,payload) in enumerate(data.items())])
        return tag, data, release

    def test_verified_release_and_race(self):
        tag, data, release = self.fixture()
        def get(path):
            if path.startswith("git/"):
                return [{"ref": "refs/tags/" + tag}]
            return release
        def retrieve(url, path):
            path.write_bytes(data[url.rsplit("/", 1)[-1]])
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "assets"
            receipt = Path(tmp) / "receipt.json"
            result = fetch(output, receipt, get, retrieve)
            self.assertEqual(result["tag"], tag)
            self.assertEqual(result["validated_core_prefixes"], 1)
            self.assertEqual(set(result["assets"]), set(NAMES))
            self.assertTrue(receipt.is_file())
            def changed(url, path):
                retrieve(url, path)
                release["id"] += 1
            receipt.unlink()
            with self.assertRaises(ValueError):
                fetch(output, receipt, get, changed)
            self.assertFalse(receipt.exists())

    def test_bad_digest_and_schema_fail_closed(self):
        tag, data, release = self.fixture()
        release["assets"][0]["digest"] = None
        with self.assertRaises(ValueError):
            release_assets(release, tag)

    @patch("fetch_geoip_corporate.subprocess.run")
    def test_api_auth_scoped_and_not_in_argv(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, stdout=b"[]")
        for env, expected in [({"GITHUB_TOKEN": "ghs_first", "GH_TOKEN": "ghs_second"}, b"Authorization: Bearer ghs_first\n"),
                              ({"GH_TOKEN": "ghs_second"}, b"Authorization: Bearer ghs_second\n"),
                              ({"GITHUB_TOKEN": "v1.test-token"}, b"Authorization: Bearer v1.test-token\n"),
                              ({}, None)]:
            with patch.dict("os.environ", env, clear=True):
                self.assertEqual(api("git/matching-refs/tags/latest-geoip-client-v"), [])
                args, kwargs = run.call_args
                self.assertEqual(kwargs["input"], expected)
                self.assertEqual(args[0][-1], f"https://api.github.com/repos/{REPO}/git/matching-refs/tags/latest-geoip-client-v")
                self.assertNotIn("-L", args[0])
                self.assertNotIn("ghs_first", " ".join(args[0]))
                self.assertNotIn("ghs_second", " ".join(args[0]))
                download("https://github.com/example/asset", Path("fixture"))
                args, kwargs = run.call_args
                self.assertNotIn("--header", args[0])
                self.assertNotIn("input", kwargs)

    @patch("fetch_geoip_corporate.subprocess.run")
    def test_api_rejects_header_injection(self, run):
        with patch.dict("os.environ", {"GITHUB_TOKEN": "token\nInjected: yes"}, clear=True):
            with self.assertRaises(ValueError):
                api("git/matching-refs/tags/latest-geoip-client-v")
        run.assert_not_called()
