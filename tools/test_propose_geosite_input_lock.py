from copy import deepcopy
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from locked_geosite_inputs import read_lock
from propose_geosite_input_lock import propose_row, report

ROOT=Path(__file__).resolve().parents[1]
REV="b"*40
DATA=b"fixture source bytes\n"
DIGEST=hashlib.sha256(DATA).hexdigest()


class ProposalTests(unittest.TestCase):
    def setUp(self):
        self.lock=read_lock(ROOT/"data/geosite-inputs.lock.json")
        self.rows={r["name"]:r for r in self.lock["sources"]}
        self.tmp=TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work=Path(self.tmp.name)

    def test_raw_source_is_pinned_before_download(self):
        old=self.rows["davoyan"]
        endpoints=[]
        urls=[]
        def request(endpoint):
            endpoints.append(endpoint)
            return {"sha":REV}
        def fetch(url,path,limit):
            urls.append(url)
            path.write_bytes(DATA)
        new=propose_row(old,self.work,request,fetch)
        self.assertEqual(endpoints,[f"repos/{old['repository']}/commits/main"])
        self.assertEqual(urls,[f"https://raw.githubusercontent.com/{old['repository']}/{REV}/domains/category-ru-legacy.txt"])
        self.assertEqual(new["sha256"],DIGEST)
        self.assertEqual(new["size"],len(DATA))
        self.assertNotEqual(old["revision"],REV)

    def test_runetfreedom_pinned_checksum(self):
        old=self.rows["runetfreedom"]
        urls=[]
        def fetch(url,path,limit):
            urls.append(url)
            path.write_bytes((DIGEST+"  geosite.dat\n").encode() if url.endswith(".sha256sum") else DATA)
        new=propose_row(old,self.work,lambda _:{"sha":REV},fetch)
        self.assertEqual(new["sha256"],DIGEST)
        self.assertEqual(urls[1],urls[0]+".sha256sum")
        def bad(url,path,limit):
            path.write_bytes(b"bad" if url.endswith(".sha256sum") else DATA)
        with self.assertRaisesRegex(ValueError,"checksum mismatch"):
            propose_row(old,self.work,lambda _:{"sha":REV},bad)

    def release(self,old):
        tag="v-fixture"
        filename=old["url"].rsplit("/",1)[1]
        url=f"https://github.com/{old['repository']}/releases/download/{tag}/{filename}"
        return dict(tag_name=tag,draft=False,prerelease=False,assets=[
            dict(name=filename,id=12345,size=len(DATA),digest="sha256:"+DIGEST,
                 state="uploaded",browser_download_url=url)])

    def test_release_checks_asset_digest_and_rechecks_metadata(self):
        old=self.rows["hydra"]
        release=self.release(old)
        calls=[]
        def request(endpoint):
            calls.append(endpoint)
            return deepcopy(release) if endpoint.endswith("/releases/latest") else {"sha":REV}
        new=propose_row(old,self.work,request,lambda url,path,limit:path.write_bytes(DATA))
        self.assertEqual(new["asset"]["id"],12345)
        self.assertEqual(new["sha256"],DIGEST)
        self.assertEqual(sum(x.endswith("/releases/latest") for x in calls),2)
        with self.assertRaisesRegex(ValueError,"bytes do not match"):
            propose_row(old,self.work,request,lambda url,path,limit:path.write_bytes(b"X"*len(DATA)))
        def moving(endpoint):
            if endpoint.endswith("/releases/latest"):
                obj=deepcopy(release)
                obj["assets"][0]["id"]+=len(calls)
                calls.append(endpoint)
                return obj
            return {"sha":REV}
        with self.assertRaisesRegex(ValueError,"metadata moved"):
            propose_row(old,self.work,moving,lambda url,path,limit:path.write_bytes(DATA))

    def test_release_missing_digest_or_duplicate_asset_rejected(self):
        old=self.rows["kirill"]
        for mutation in ("digest","duplicate","draft"):
            obj=self.release(old)
            if mutation=="digest":
                obj["assets"][0]["digest"]=None
            elif mutation=="duplicate":
                obj["assets"].append(deepcopy(obj["assets"][0]))
            else:
                obj["draft"]=True
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):
                propose_row(old,self.work,lambda _:obj,
                    lambda *args:self.fail("invalid release must not download"))

    def test_metadata_only_change_is_not_authorization(self):
        new=deepcopy(self.lock)
        new["sources"][0]["revision"]=REV
        result=report(self.lock,new,"a"*64,"b"*64)
        self.assertTrue(result["sources"][0]["changed"])
        self.assertFalse(result["sources"][0]["bytes_changed"])
        self.assertFalse(result["authorization"])
        self.assertFalse(result["semantic_gate_verified"])
        self.assertFalse(result["offline_recovery_verified"])
        self.assertTrue(result["baseline_change_requires_review"])
        self.assertEqual(result["rolling_publication_gate_effect"],"none")
