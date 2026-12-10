import json
from pathlib import Path
import unittest
from unittest.mock import Mock
from fetch_official_endpoints import (bounded_body,collect,fetch,level0,parse_hosts,
                                      resolve,validate_registry)

FIXTURES=Path(__file__).resolve().parents[1]/"tests/fixtures/official-endpoints"

def source(id="vendor"):
    return dict(id=id,owner="Vendor",url="https://docs.vendor.net/endpoints",parser_type="html",
                license_note="Host facts only",max_bytes=2097152,enabled=True,
                host_suffixes=["vendor.net"],required_hosts=["api.vendor.net"])

class TestOfficialEndpoints(unittest.TestCase):
    def test_local_parsers(self):
        for name,parser in (("endpoints.html","html"),("endpoints.md","markdown"),
                            ("endpoints.json","json_endpoints"),("openapi.json","openapi_json")):
            self.assertEqual(parse_hosts((FIXTURES/name).read_bytes(),parser,["vendor.net"],["api.vendor.net"]),
                             ["api.vendor.net","auth.vendor.net"])
    def test_registry(self):
        sources=validate_registry(json.loads((FIXTURES.parents[2]/"data/official-endpoint-sources.json").read_text()))
        self.assertGreaterEqual(len(sources),5)
        self.assertLessEqual(len(sources),10)
    def test_degraded_isolated_and_304_reapplies_policy(self):
        def transport(s,old):
            if s["id"]=="bad":
                return 200,b"<html>layout drift</html>",s["url"],None,None
            return 200,(FIXTURES/"endpoints.html").read_bytes(),s["url"],'"v1"',"Fri, 04 Dec 2026 00:00:00 GMT"
        report,cache=collect([source(),source("bad")],{},lambda h:None,transport=transport)
        self.assertEqual([x["source_health"] for x in report["sources"]],["healthy","degraded"])
        self.assertEqual(len(report["candidates"]),2)
        self.assertEqual(report["sources"][1]["reason"],"missing_endpoint_anchors")
        def unchanged(s,old):
            self.assertEqual(old["etag"],'"v1"')
            return 304,None,s["url"],None,None
        report,new=collect([source()],cache,lambda h:"covered" if h.startswith("auth") else None,transport=unchanged)
        self.assertEqual([x["host"] for x in report["candidates"]],["api.vendor.net"])
        self.assertEqual(new,cache)
        self.assertEqual(report["observed_hosts"],["api.vendor.net","auth.vendor.net"])
    def test_ssrf_and_size(self):
        for ip in ("127.0.0.1","169.254.169.254","10.0.0.1","100.64.1.1","::1","ff02::1","::ffff:127.0.0.1"):
            with self.subTest(ip=ip),self.assertRaises(ValueError):
                resolve("docs.vendor.net",lambda *a,**k:[(0,0,0,"",(ip,443))])
        response=Mock()
        response.getheader.side_effect=lambda name: "12" if name=="Content-Length" else None
        with self.assertRaises(ValueError):
            bounded_body(response,10)
        response.getheader.side_effect=lambda name:None
        response.read.side_effect=[b"x"*11]
        with self.assertRaises(ValueError):
            bounded_body(response,10)
        connection=Mock()
        connection.return_value.getresponse.return_value.status=302
        connection.return_value.getresponse.return_value.getheader.return_value="https://169.254.169.254/"
        with self.assertRaises(ValueError):
            fetch(source(),{},resolver=lambda h:["8.8.8.8"],connection=connection)
        self.assertEqual(connection.call_count,1)
    def test_conditional_headers_and_get_only(self):
        conn=Mock()
        response=conn.return_value.getresponse.return_value
        response.status=304
        s=source()
        old={"final_url":s["url"],"etag":'"v1"',"last_modified":"Fri, 04 Dec 2026 00:00:00 GMT"}
        self.assertEqual(fetch(s,old,resolver=lambda h:["8.8.8.8"],connection=conn)[0],304)
        args,kwargs=conn.return_value.request.call_args
        self.assertEqual(args,("GET","/endpoints"))
        self.assertEqual(kwargs["headers"]["If-None-Match"],'"v1"')
        self.assertEqual(kwargs["headers"]["If-Modified-Since"],old["last_modified"])
    def test_level0(self):
        cats={"RU":{"domain":["api.vendor.net"],"domain_suffix":["ru","covered.net"]},
              "BLOCK":{"domain_suffix":["blocked.net"]}}
        for host in ("example.com","api-staging.vendor.net","service.ru","api.vendor.net",
                     "child.covered.net","api.blocked.net","bad.vendor.net","child.banned.net"):
            self.assertIsNotNone(level0(host,cats,{"bad.vendor.net":"hold"},{"banned.net"}),host)
        self.assertIsNone(level0("auth.vendor.net",cats,{},set()))
        self.assertIsNotNone(level0("vendor.net",cats,{},set(),{"vendor.net"}))
        self.assertIsNone(level0("auth.vendor.net",cats,{},set(),{"vendor.net"}))

if __name__=="__main__":
    unittest.main()
