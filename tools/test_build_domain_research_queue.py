import csv
import tempfile
import unittest
from pathlib import Path
from build_domain_research_queue import corporate_candidates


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
