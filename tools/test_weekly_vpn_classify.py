import unittest
from weekly_vpn_classify import classify

def evidence(status=200,body="content",title="",headers=None,ru=False,error=""):
    return dict(host="example.com",error=error,hops=[dict(tcp=True,tls=True,tls_verified=True,
        http=status,body_sample=body,title=title,headers=headers or {},ip="8.8.8.8",
        ru_prefixes={"8.8.8.8":["8.8.8.0/24 AS1"]} if ru else {})])

class ClassifierTest(unittest.TestCase):
    def test_positive_and_generic(self):
        self.assertEqual(classify(evidence())[0],"ALIVE_RU")
        self.assertEqual(classify(evidence(401,"",headers={"www-authenticate":"Bearer"}))[0],"INFRA_EXPECTED")
        self.assertEqual(classify(evidence(403,'{"error":"forbidden"}',headers={"content-type":"application/json"},ru=True))[0],"INFRA_EXPECTED")
        self.assertEqual(classify(evidence(403,"Forbidden",ru=True))[0],"UNKNOWN")
        self.assertEqual(classify(evidence(404,"not found",headers={"cf-ray":"test"}))[0],"UNKNOWN")
        self.assertEqual(classify(evidence(200,"",headers={"content-type":"application/grpc","grpc-status":"12"}))[0],"INFRA_EXPECTED")
    def test_block_and_parking_override(self):
        for ev in [evidence(451),evidence(200,title="Just a moment..."),evidence(403,"Error 1020",ru=True),
                   evidence(302,headers={"location":"https://example.com/blocked"},error="redirect_unverified"),
                   evidence(200,"not available in your country"),evidence(403,"Qrator access denied")]:
            self.assertEqual(classify(ev)[0],"GEO_OR_WAF_BLOCKED")
        self.assertEqual(classify(evidence(200,"this domain is parked"))[0],"UNKNOWN")
    def test_error_and_tls(self):
        self.assertEqual(classify(evidence(error="http_timeout"))[0],"UNKNOWN")
        ev=evidence();ev["hops"][0]["tls_verified"]=False
        self.assertEqual(classify(ev)[0],"UNKNOWN")

    def test_ambiguous_encoding_json_and_negative_dns(self):
        self.assertEqual(classify(evidence(200,"content",headers={"content-encoding":"gzip"}))[0],"UNKNOWN")
        self.assertEqual(classify(evidence(200,'{"error":"bad"}',headers={"content-type":"application/json"}))[0],"UNKNOWN")
        self.assertEqual(classify(evidence(error="tcp_refused"))[0],"DEAD")
        self.assertEqual(classify(evidence(error="dns_nxdomain"))[0],"UNKNOWN")
        self.assertEqual(classify(evidence(302,headers={"location":"https://["}))[0],"UNKNOWN")

    def test_empty_service_requires_independent_identity(self):
        ev=evidence(204,"",headers={"content-type":"application/json"},ru=True)
        ev["host"]="api.example.com"
        self.assertEqual(classify(ev)[0],"INFRA_EXPECTED")
        ev["host"]="example.com"
        self.assertEqual(classify(ev)[0],"UNKNOWN")
