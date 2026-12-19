import unittest

from weekly_vpn_classify import classify_many
from weekly_vpn_jsonl import encode
from weekly_vpn_utls import observation_records


class ObservationRecordsTest(unittest.TestCase):
    def test_native_envelopes_match_producer_fields(self):
        names=["api.example.net","down.example.net","parked.example.net"]
        rows=[dict(host=h,url="https://"+h+"/",rule="full:"+h,type="full") for h in names]
        hops=[dict(http=200,tls_verified=True,tls_trust_store="system",tcp=True,tls=True,
                   body_sample="Рабочий сервис"),
              dict(http=None,tls_verified=False,error="tls_timeout"),
              dict(http=200,tls_verified=True,tls_trust_store="system",tcp=True,tls=True,
                   body_sample="This domain is parked")]
        observations={h:dict(host=h,observed_at="2026-12-19T01:00:00Z",hops=[hop])
                      for h,hop in zip(names,hops)}
        binding=dict(evidence_contract=2,batch_index=0,plan_sha256="a"*64,batch_sha256="b"*64)
        identity=dict(source_run="123",source_sha="c"*40,source_attempt="1")
        result,count=observation_records(rows,observations,binding=binding,identity=identity,
            asn=123,address="8.8.8.8",sources=["metadata","ripe"],receipt="d"*64)
        classifications=classify_many([observations[h] for h in names])
        expected=[]
        for row,hop,classification in zip(rows,hops,classifications):
            verdict=classification["verdict"]
            tls=0 if hop.get("tls_verified") is True else None
            ok=bool(hop.get("http") and tls==0)
            expected.append(dict(row,**identity,**binding,vpn_country="RU",vpn_asn=123,
                vpn_exit_ip="8.8.8.8",asn_conflict=False,verified_by_sources=["metadata","ripe"],
                engine="utls-chrome",state="available" if verdict=="ALIVE_RU" else verdict,
                http=hop.get("http"),tls_verify_result=tls,curl_exit=0 if ok else -1,
                observed_at=observations[row["host"]]["observed_at"],http_method="GET",
                verdict=verdict,reason=classification["reason"],reason_code=classification["reason_code"],
                tls_trust_store=hop.get("tls_trust_store"),evidence=observations[row["host"]],
                exit_receipt_sha256="d"*64))
        self.assertEqual(result,expected)
        self.assertEqual(count,2)
        self.assertTrue(all(encode(record).isascii() for record in result))

    def test_partition_mismatch_fails(self):
        row=dict(host="api.example.net",url="https://api.example.net/",rule="full:api.example.net",type="full")
        with self.assertRaises(ValueError):
            observation_records([row],{row["host"]:dict(host="other.example.net")},
                binding=dict(evidence_contract=2,batch_index=0,plan_sha256="a"*64,batch_sha256="b"*64),
                identity=dict(source_run="123",source_sha="c"*40,source_attempt="1"),
                asn=123,address="8.8.8.8",sources=[],receipt="d"*64)
