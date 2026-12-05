import hashlib
from pathlib import Path
import tempfile
import unittest

from fetch_geoip_corporate import REPO, NAMES, select_tag, release_assets, fetch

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
