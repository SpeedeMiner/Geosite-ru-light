import json
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from weekly_vpn_jsonl import lines, encode
from weekly_vpn_utls import probe_names


class VPNJsonlTest(unittest.TestCase):
    def test_unicode_http_text_survives_legacy_adapter(self):
        for ch in ("\u0085","\u2028","\u2029"):
            with self.subTest(ch=repr(ch)):
                record={"host":"vendor.net","evidence":{"title":"Сервис"+ch+"закрыт"}}
                legacy=json.dumps(record,ensure_ascii=False)+"\n"
                self.assertGreater(len(legacy.splitlines()),1)
                self.assertEqual([json.loads(s) for s in lines(legacy)],[record])
                safe=encode(record)
                self.assertTrue(safe.isascii())
                self.assertEqual([json.loads(s) for s in safe.splitlines()],[record])

    def test_go_stdout_lf_framing_and_partition(self):
        rows=[{"host":"a.net","hops":[{"title":"a\u0085b"}]},
              {"host":"b.net","hops":[{"title":"c\u2028d\u2029e"}]}]
        raw="".join(json.dumps(r,ensure_ascii=False)+"\n" for r in rows)
        with patch("weekly_vpn_utls.subprocess.run",return_value=SimpleNamespace(stdout=raw)), \
             patch("weekly_vpn_utls.metrics_event"), patch("weekly_vpn_utls.combine",return_value={}):
            result=probe_names(["a.net","b.net"],"probe","prefixes","tun0")
            self.assertEqual(result,{r["host"]:r for r in rows})
            with self.assertRaisesRegex(ValueError,"partition mismatch"):
                probe_names(["a.net"],"probe","prefixes","tun0")

    def test_truncation_and_blank_record_are_not_repaired(self):
        for raw in ('{"host":"incomplete\n','{}\n\n','{}\n{"host":\n'):
            with self.subTest(raw=raw), self.assertRaises(json.JSONDecodeError):
                [json.loads(s) for s in lines(raw)]
        self.assertEqual(lines(""),[])
        self.assertEqual(lines("{}\n"),["{}"])
        self.assertEqual(lines("{}"),["{}"])
        with self.assertRaises(ValueError):
            encode({"number":float("nan")})
