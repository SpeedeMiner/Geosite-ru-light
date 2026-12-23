import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import discover_corporate_domains as discovery
from discovery_graph import DiscoveryGraph
from locked_geosite_inputs import Counters, NOT


class ShodanIntegrationTests(unittest.TestCase):
    def setUp(self):
        from locked_geosite_inputs import locked_cli
        self.binary = os.environ.get("SHODAN_TEST_DELTA") or locked_cli()[1]
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.policy = self.root / "policy.tsv"
        self.policy.write_text("ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS100\tCORE_CORPORATE\tA\tcore\n")
        self.prefixes = self.root / "prefixes.txt"
        self.prefixes.write_text("8.8.8.0/24 # AS100\n")
        self.dat = self.root / "empty.dat"
        self.dat.write_bytes(bytes.fromhex("0a040a0252550a070a05424c4f434b"))
        self.reviews = self.root / "reviews.tsv"
        self.reviews.write_text("")
        self.seeds = self.root / "seeds.tsv"
        self.seeds.write_text("A\tseed.ru\n")
        self.args = SimpleNamespace(asn_discovery=self.binary, asn_policy=self.policy,
                                    asn_prefixes=self.prefixes, covered_dat=self.dat,
                                    asn_reviews=self.reviews, max_shodan=12)
        self.graph = DiscoveryGraph([("A", "seed.ru")], denylist=[], go_binary=self.binary)
        self.state = {}
        self.rows = []

    def test_replay_graph_and_intake(self):
        evidence = discovery.append_shodan_observations(
            self.rows, self.graph, self.state, {"seed.ru": ["8.8.8.8"]}, self.args, {"RU": {}, "BLOCK": {}},
            fixtures={"8.8.8.8": {"hostnames": ["api.vendor.net", "old.ru"]}},
            forward_dns={"api.vendor.net": ["8.8.8.8"]})
        self.assertEqual(evidence["admitted"], 1)
        self.assertEqual(self.state["shodan_cursor"], "8.8.8.8")
        self.assertEqual(self.rows[0]["signals"], "SHODAN_IP_FORWARD")
        request = dict(graph=self.graph.artifact(), rows=self.rows, seeds=["seed.ru"],
                       denylist=[], state=dict(schema_version=1, **self.state))
        result = subprocess.run([self.binary, "discovery-artifact"], input=json.dumps(request),
                                text=True, capture_output=True, check=True)
        self.assertFalse(json.loads(result.stdout)["authorization"])
        import csv
        raw = self.root / "raw.tsv"
        with raw.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=discovery.FIELDS, delimiter="\t")
            writer.writeheader()
            writer.writerows(self.rows)
        queue = self.root / "queue.tsv"
        subprocess.run([self.binary, "discovery-review", str(raw), str(self.dat),
                        str(self.reviews), str(self.root / "report.md"), str(queue)], check=True, capture_output=True)
        intake = dict(path=str(queue), seeds=str(self.seeds), denylist="data/shared-infra-denylist.txt",
                      core=True, policy={"100": ["CORE_CORPORATE", "A"]}, stamp="2026-12-20T00:00:00Z")
        result = subprocess.run([self.binary, "corporate-intake"], input=json.dumps(intake),
                                text=True, capture_output=True, check=True)
        self.assertIn("ru_asn_ip", json.loads(result.stdout)["api.vendor.net"]["reasons"])

    def test_empty_and_failed_attempts(self):
        with patch.object(discovery, "COUNTERS", Counters()):
            evidence = discovery.append_shodan_observations(
                self.rows, self.graph, self.state, {}, self.args, {}, fixtures={}, forward_dns={})
            self.assertEqual(evidence["attempted"], [])
            self.assertNotIn("shodan_cursor", self.state)
            with patch.object(discovery.subprocess, "run", side_effect=subprocess.TimeoutExpired("native", 1)):
                evidence = discovery.append_shodan_observations(
                    self.rows, self.graph, self.state, {}, self.args, {}, fixtures={})
            self.assertEqual(self.rows, [])
            self.assertEqual(discovery.COUNTERS.snapshot()["shodan"], NOT)
            self.assertEqual(evidence["errors"], 1)
