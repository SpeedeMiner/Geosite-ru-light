"""CI-only real snapshot test; ordinary local suite skips without pinned inputs."""
import json
import os
from pathlib import Path
import unittest
from domain_verification_codec import read_state,serialize,digest,canonical
from apply_auto_promotion import reconcile_receipts,digest as receipt_digest

class RealStateTest(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("GEOSITE_REAL_STATE_FIXTURE") and os.environ.get("GEOSITE_REAL_STATE_MAIN"),"pinned real State not supplied")
    def test_real_lossless_reconciliation(self):
        raw=Path(os.environ["GEOSITE_REAL_STATE_FIXTURE"]).read_bytes()
        base=os.environ["GEOSITE_REAL_STATE_MAIN"]
        original=read_state(raw)
        self.assertEqual(json.loads(raw)["schema_version"],2)
        compact=serialize(original,version=3)
        self.assertEqual(json.loads(compact)["schema_version"],3)
        expanded=read_state(compact)
        self.assertEqual(canonical(original),canonical(expanded))
        self.assertEqual(digest(original),digest(expanded))
        self.assertEqual(receipt_digest(original),receipt_digest(expanded))
        self.assertEqual(reconcile_receipts(base,original),reconcile_receipts(base,expanded))
        self.assertEqual(read_state(serialize(expanded,version=2)),original)
        print("STATE_REAL_ROUNDTRIP "+json.dumps(dict(domains=len(original["domains"]),original_bytes=len(raw),compact_bytes=len(compact),digest=digest(original)),sort_keys=True))
