import unittest
import tempfile
from pathlib import Path
from retired_domains import proposal,validate,conflicts,due,read

class RetiredDomainsTest(unittest.TestCase):
    def registry(self,kind="full"):
        h="example.com"
        return dict(schema_version=1,domains={h:proposal(h,kind+":"+h,"2026-12-01","a"*64",["upstream:test"])})

    def test_full_is_not_suffix(self):
        r=self.registry()
        self.assertEqual(conflicts(r,"full:example.com"),["example.com"])
        self.assertEqual(conflicts(r,"full:api.example.com"),[])
        self.assertEqual(conflicts(r,"domain:example.com"),["example.com"])
        with self.assertRaises(ValueError): conflicts(r,"domain:com")
        h="old.example.com"
        child=dict(schema_version=1,domains={h:proposal(h,"full:"+h,"2026-12-01","a"*64,["upstream:test"])})
        self.assertEqual(conflicts(child,"domain:example.com"),[h])

    def test_suffix_and_due(self):
        r=self.registry("domain")
        self.assertEqual(conflicts(r,"full:api.example.com"),["example.com"])
        self.assertEqual(due(r,"2026-12-14"),[])
        self.assertEqual(due(r,"2026-12-15"),["example.com"])

    def test_invalid_registry(self):
        r=self.registry();r["domains"]["example.com"]["operation_id"]="b"*64
        with self.assertRaises(ValueError): validate(r)
        with self.assertRaises(ValueError): proposal("example.ru","domain:example.ru","2026-12-01","a"*64,["source"])
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"registry.json";p.write_text('{"schema_version":1,"domains":{},"domains":{}}')
            with self.assertRaises(ValueError): read(p)

if __name__=="__main__":
    unittest.main()
