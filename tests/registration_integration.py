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
        self.assertEqual(reg.registrable("one.two.example.co.uk"),"example.co.uk")
        self.assertEqual(reg.registrable("tenant.github.io"),"github.io")
        self.assertEqual(reg.registrable("a.www.ck"),"www.ck")
        self.assertIsNone(reg.registrable("co.uk"))
        self.assertIsNone(reg.registrable("name.ru"))
        self.assertEqual(reg.check("name.ru"),{"status":"inconclusive","reason":"no_safe_registrable_domain"})

    def test_real_psl_and_cli_root_mapping(self):
        hosts=[f"sub{i}.example.co.uk" for i in range(5)]
        original_psl=reg.icann_psl
        expected={h:{"status":"unregistered","registrable_domain":"example.co.uk"} for h in hosts}
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"hosts.txt"
            path.write_text("\n".join(hosts)+"\n")
            for args,stdin in ((["--batch","--input",str(path)],""),(["--batch"],path.read_text())):
                with patch.object(reg,"icann_psl",wraps=original_psl) as psl, \
                     patch("discovery_cursor_artifact.native",return_value=json.dumps({"value":expected,"counts":{}}).encode()) as native, \
                     patch.object(sys,"argv",["check_domain_registration.py",*args]), \
                     patch.object(sys,"stdin",io.StringIO(stdin)),contextlib.redirect_stdout(io.StringIO()) as out:
                    reg.main()
                self.assertEqual(json.loads(out.getvalue()),expected)
                psl.assert_called_once()
                native.assert_called_once()
                request=json.loads(native.call_args.kwargs["raw"])
                self.assertEqual(request["targets"],[dict(host=h,root="example.co.uk") for h in hosts])
                print("BATCH_FIXTURE",json.dumps({"hosts":5,"unique_roots":1,"native_requests":1}))

if __name__=="__main__":
    unittest.main(verbosity=2)
