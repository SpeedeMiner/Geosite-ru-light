import csv
import tempfile
import unittest
from pathlib import Path
from build_domain_research_queue import corporate_candidates, corporate_admission_summary


class CorporateQueueTest(unittest.TestCase):
    def test_priority_and_valid_reasons(self):
        fields = ["domain","review_priority","other_dat_categories","signals","seeds",
                  "evidence","matched_core_asns","dns_checked","review_decision","auto_direct"]
        def row(host, priority="PRIORITY_MANUAL_REVIEW", signals="CSP", asns="", seeds=""):
            return [host,priority,"",signals,seeds,"observed",asns,"yes","UNREVIEWED","NO"]
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"review.tsv"
            with path.open("w", newline="") as stream:
                w=csv.writer(stream,delimiter="\t")
                w.writerow(fields)
                w.writerows([row("tracker.example.net","WEAK_FOREIGN_DEPENDENCY"),
                    row("empty.example.net"),row("core.example.net",asns="AS100"),
                    row("shared.example.net",asns="AS200"),
                    row("san.example.net",signals="TLS_SAN",asns="AS100",seeds="yandex.ru (Yandex)"),
                    row("unverified.example.net",signals="CT_SAN",seeds="unknown.ru (X)"),
                    row("habr.com",signals="TLS_SAN",seeds="yandex.ru (Yandex)"),
                    row("ads.icq.com",asns="AS100"), row("sub.xn--d1abkf4ap.fun",asns="AS100")])
            policy={100:("CORE_CORPORATE","Y"),200:("SHARED_INFRA","X")}
            snapshot={"tag":"latest-geoip-client-v41"}
            out=corporate_candidates(path,core_snapshot=snapshot,policy=policy,observed_at="2026-12-09")
            self.assertEqual(set(out),{"core.example.net","san.example.net"})
            self.assertEqual(out["core.example.net"]["reasons"],["ru_asn_ip"])
            self.assertEqual(out["san.example.net"]["reasons"],["corporate_san_or_seed","ru_asn_ip"])
            self.assertEqual(set(corporate_candidates(path)),{"san.example.net"})
            self.assertEqual(corporate_admission_summary(out), {
                "accepted":2, "reasons":{"corporate_san_or_seed":1,"ru_asn_ip":2}, "empty_reasons":0})

    def test_bound_official_diagnostic_and_backlog(self):
        import json
        from build_domain_research_queue import official_candidates
        from fetch_official_endpoints import validate_registry
        from augment_weekly_vpn_plan import augment
        registry=validate_registry(json.loads(Path("data/official-endpoint-sources.json").read_text()))
        vendor=next(s for s in registry if s["id"]=="payselection-sdk")
        host="api.payselection.com"
        identity=dict(base="a"*40,run="123",attempt="1",event="schedule",rolling_sha="b"*64)
        sources=[dict(id=s["id"],owner=s["owner"],url=s["url"],source_health="degraded",candidates=0)
                 for s in registry]
        next(s for s in sources if s["id"]==vendor["id"]).update(source_health="healthy",candidates=1,content_sha256="c"*64)
        report=dict(schema_version=1,production_authorization=False,source_sha=identity["base"],
                    source_run="123",source_attempt="1",event="schedule",rolling_sha256="b"*64,
                    sources=sources,observed_hosts=[host],
                    candidates=[dict(host=host,rule="full:"+host,provenance=[dict(source_id=vendor["id"],
                         owner=vendor["owner"],documentation_url=vendor["url"],content_sha256="c"*64)])])
        cats={"RU":{"domain_suffix":["ru"]}}
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"official.json"
            path.write_text(json.dumps(report))
            def read(**kw):
                return official_candidates(path,**identity,**kw)
            opts=dict(categories=cats,reviews={},banned=set())
            new=read(**opts)
            self.assertEqual(set(new),{host})
            self.assertEqual(new[host]["reasons"],[])
            self.assertEqual(new[host]["official_observation"]["source_attempt"],"1")
            self.assertEqual(new[host]["official_observation"]["rolling_sha256"],"b"*64)
            self.assertEqual(read(categories={"RU":{"domain":[host]}},reviews={},banned=set()),{})
            self.assertEqual(read(categories=dict(cats,BLOCK={"domain_suffix":["payselection.com"]}),reviews={},banned=set()),{})
            self.assertEqual(read(categories=cats,reviews={host:"hold"},banned=set()),{})
            self.assertEqual(read(categories=cats,reviews={},banned=set(),weekly_holds={host}),{})
            self.assertEqual(read(categories=cats,reviews={},banned={"payselection.com"}),{})
            first=augment({"targets":[]},cats,{},set(),{"domains":{}},new)
            self.assertEqual(first["targets"][0]["type"],"full")
            self.assertEqual(first["targets"][0]["direct_reasons"],[])
            restored=augment({"targets":[]},cats,{},set(),{"domains":{},"research_queue":first["research_queue"]},{})
            self.assertEqual(first["targets"],restored["targets"])
            self.assertEqual(restored["research_queue"][host]["first_seen_at"],new[host]["first_seen_at"])
            self.assertEqual(restored["research_queue"][host]["official_observation"],new[host]["official_observation"])
            retained={"domains":{},"research_queue":first["research_queue"]}
            self.assertEqual(augment({"targets":[]},cats,{},set(),retained,{},manual_holds={host})["research_queue"],{})
            from retired_domains import proposal
            registry={"schema_version":1,"domains":{host:proposal(host,"full:"+host,"2026-12-09","a"*64,["local/ru.txt"])}}
            self.assertEqual(augment({"targets":[]},cats,{},set(),retained,{},retirement_registry=registry)["research_queue"],{})
            # A validated document is not allowed to overwrite an existing
            # typed external target or manufacture corporate SAN evidence.
            existing=dict(host=host,cohort="weekly_delta",type="domain",rule=host,
                          url="https://"+host+"/",markers="",source="current semantic delta")
            plan=augment({"targets":[existing]},cats,{},set(),{"domains":{}},new)
            self.assertEqual(plan["targets"][0]["type"],"domain")
            self.assertEqual(plan["targets"][0]["direct_reasons"],[])
            self.assertEqual(plan["targets"][0]["research"]["official_observation"],new[host]["official_observation"])
            for field,value in (("source_attempt","2"),("rolling_sha256","d"*64),("production_authorization",True)):
                path.write_text(json.dumps(dict(report,**{field:value})))
                with self.assertRaises(ValueError):
                    read(**opts)
            report["candidates"][0]["provenance"][0]["content_sha256"]="e"*64
            path.write_text(json.dumps(report))
            with self.assertRaises(ValueError):
                read(**opts)

    def test_weak_seed_and_external_inventory_are_reasonless(self):
        from augment_weekly_vpn_plan import augment
        fields=["domain","review_priority","other_dat_categories","signals","seeds",
                "evidence","matched_core_asns","dns_checked","review_decision","auto_direct"]
        def row(host,signals,seeds="",dns="yes",categories=""):
            return [host,"WEAK_FOREIGN_DEPENDENCY",categories,signals,seeds,
                    "observed","",dns,"UNREVIEWED","NO"]
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"weak.tsv"
            with path.open("w",newline="") as stream:
                w=csv.writer(stream,delimiter="\t")
                w.writerow(fields)
                w.writerows([row("seed.geosite-fixture.net","DNS_CNAME","yandex.ru (Yandex)"),
                    row("inventory.geosite-fixture.net","EXTERNAL_INVENTORY"),
                    row("tracker.geosite-fixture.net","CSP","yandex.ru (Yandex)"),
                    row("unknown.geosite-fixture.net","DNS_CNAME","unknown.ru (X)"),
                    row("unchecked.geosite-fixture.net","EXTERNAL_INVENTORY",dns="no"),
                    row("protected.geosite-fixture.net","DNS_CNAME","yandex.ru (Yandex)",categories="BLOCK")])
            new=corporate_candidates(path,observed_at="2026-12-14T00:00:00+00:00")
            self.assertEqual(set(new),{"seed.geosite-fixture.net","inventory.geosite-fixture.net"})
            self.assertTrue(all(not m["reasons"] for m in new.values()))
            self.assertEqual(corporate_admission_summary(new), {
                "accepted":2, "reasons":{}, "empty_reasons":2})
            mixed=dict(new, **{"strong.geosite-fixture.net":{"reasons":["ru_asn_ip"]}})
            self.assertEqual(corporate_admission_summary(mixed), {
                "accepted":3, "reasons":{"ru_asn_ip":1}, "empty_reasons":2})
            self.assertEqual(corporate_admission_summary({}), {
                "accepted":0, "reasons":{}, "empty_reasons":0})
            for invalid in ({"reasons":[]}, dict(new["seed.geosite-fixture.net"], signals=["CSP"]),
                            dict(new["inventory.geosite-fixture.net"], dns_checked="no")):
                with self.assertRaisesRegex(ValueError,"without diagnostic evidence"):
                    corporate_admission_summary(dict(new, **{"invalid.geosite-fixture.net":invalid}))
            cats={"RU":{"domain_suffix":["ru"]}}
            # Reserved examples must still be rejected by the real Level0 gate.
            new["seed.example.net"]=dict(new["seed.geosite-fixture.net"])
            first=augment({"targets":[]},cats,{},set(),{"domains":{}},new)
            self.assertEqual(set(first["research_queue"]),{"seed.geosite-fixture.net","inventory.geosite-fixture.net"})
            self.assertEqual({r["host"] for r in first["targets"]},set(first["research_queue"]))
            self.assertEqual(len(first["targets"]),2)
            self.assertTrue(all(not r["direct_reasons"] for r in first["targets"]))
            state={"domains":{},"research_queue":first["research_queue"]}
            second=augment({"targets":[]},cats,{},set(),state,{})
            self.assertEqual(second["research_queue"],first["research_queue"])
            self.assertEqual(second["targets"],first["targets"])
            third=augment({"targets":[]},cats,{},set(),state,{},manual_holds={"seed.geosite-fixture.net"})
            self.assertEqual(set(third["research_queue"]),{"inventory.geosite-fixture.net"})
