"""Read-only integration with the production-pinned ICANN PSL and native registry adapter."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

import check_domain_registration as reg


class RealRegistrationLibraries(unittest.TestCase):
    def test_icann_psl_not_private_and_wildcard_exception(self):
        rows=reg.registration_psl(["one.two.example.co.uk","tenant.github.io","a.www.ck",
                                  "co.uk","name.ru","unknown.invalidtld","github.io","www.ck"])
        self.assertEqual(rows["one.two.example.co.uk"]["root"],"example.co.uk")
        self.assertEqual(rows["tenant.github.io"]["root"],"github.io")
        self.assertEqual(rows["a.www.ck"]["root"],"www.ck")
        self.assertIsNone(rows["co.uk"]["root"])
        self.assertIsNone(rows["name.ru"]["root"])
        self.assertIsNone(rows["unknown.invalidtld"]["root"])
        self.assertTrue(rows["github.io"]["shared_zone"])
        self.assertFalse(rows["www.ck"]["shared_zone"])
        self.assertEqual(reg.check("name.ru"),{"status":"inconclusive","reason":"no_safe_registrable_domain"})

    def test_real_psl_and_cli_root_mapping(self):
        hosts=[f"sub{i}.example.co.uk" for i in range(5)]
        expected={h:{"status":"unregistered","registrable_domain":"example.co.uk"} for h in hosts}
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"hosts.txt"
            path.write_text("\n".join(hosts)+"\n")
            psl={h:{"root":"example.co.uk","shared_zone":False} for h in hosts}
            for args,stdin in ((["--batch","--input",str(path)],""),(["--batch"],path.read_text())):
                with patch.object(reg,"registration_psl",return_value=psl) as lookup, \
                     patch("check_domain_registration.registry_transport",return_value=expected) as native, \
                     patch.object(sys,"argv",["check_domain_registration.py",*args]), \
                     patch.object(sys,"stdin",io.StringIO(stdin)),contextlib.redirect_stdout(io.StringIO()) as out:
                    reg.main()
                self.assertEqual(json.loads(out.getvalue()),expected)
                lookup.assert_called_once_with(hosts)
                native.assert_called_once()
                request=json.loads(native.call_args.kwargs["raw"])
                self.assertEqual(request["targets"],[dict(host=h,root="example.co.uk") for h in hosts])
                print("BATCH_FIXTURE",json.dumps({"hosts":5,"unique_roots":1,"native_requests":1}))

if __name__=="__main__":
    unittest.main(verbosity=2)
