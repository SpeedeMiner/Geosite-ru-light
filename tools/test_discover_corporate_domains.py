#!/usr/bin/env python3
"""Offline regressions for review-only TLS/CSP/DNS corporate-domain discovery."""
import importlib.util
import pathlib
import tempfile
import unittest
from test_discovery_ct_integration import fixture_scheduler

ROOT = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("discover_corporate_domains", ROOT / "discover_corporate_domains.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class CorporateDiscoveryTests(unittest.TestCase):
    def test_retired_registry_excludes_asn_intake_but_restored_does_not(self):
        import json
        from types import SimpleNamespace
        from unittest.mock import patch
        import retired_domains
        import research_exclusions

        research_exclusions.canonical_exclusions.cache_clear()
        self.addCleanup(research_exclusions.canonical_exclusions.cache_clear)
        with tempfile.TemporaryDirectory() as root:
            root = pathlib.Path(root)
            registry_path = root / "data/retired-domains.json"
            registry_path.parent.mkdir()
            retired = "old-fixture.example.net"
            restored = "back-fixture.example.net"
            entries = {h: retired_domains.proposal(h, "full:" + h, "2026-01-01",
                       "1" * 64, ["fixture"]) for h in (retired, restored)}
            event = retired_domains.recovery_event(entries[restored], "2026-01-20", "2" * 64)
            registry = retired_domains.restored(dict(schema_version=1, domains=entries), restored, event)
            registry_path.write_text(json.dumps(registry), encoding="utf-8")
            read_registry = retired_domains.read
            with patch.object(research_exclusions, "reviewed_exclusions", return_value=frozenset()):
                names = research_exclusions.canonical_exclusions(root)
            self.assertTrue(research_exclusions.excluded_target(retired, names))
            self.assertFalse(research_exclusions.excluded_target(restored, names))

            candidates = [dict(domain=h, asn="AS400", ip="8.8.4.4", group="X", prefix="8.8.4.0/24")
                          for h in (retired, restored, "held-fixture.example.net")]
            args = SimpleNamespace(asn_discovery="fixture", asn_policy="policy", asn_prefixes="prefixes",
                                   covered_dat="dat", asn_reviews=root / "reviews.tsv", ct_day=mod.date(2026, 1, 21))
            args.asn_reviews.write_text("", encoding="utf-8")
            def native_level0(command, operation, *, raw, **kwargs):
                request = json.loads(raw)
                self.assertEqual((command, operation), ("official-intake", "level0"))
                return json.dumps({h: "excluded" if h in request["banned"] or h in request["weekly_holds"] else ""
                                   for h in request["hosts"]}).encode()

            with patch.object(retired_domains, "PATH", registry_path), \
                 patch.object(retired_domains, "read", side_effect=lambda _path=None: read_registry(registry_path)), \
                 patch("weekly_vpn_plan.reviewed_weekly_holds", return_value={"held-fixture.example.net"}), \
                 patch("discovery_cursor_artifact.native", side_effect=native_level0), \
                 patch.object(mod.subprocess, "run", return_value=SimpleNamespace(
                     stdout=json.dumps(dict(candidates=candidates, cursor="AS400", dns=3)))):
                graph = mod.DiscoveryGraph([("X", "seed.ru")], set())
                rows = []
                result = mod.append_asn_observations(rows, graph, {}, {}, args, {"RU": {}, "BLOCK": {}})
            self.assertEqual(result["admitted"], 1)
            self.assertEqual([row["domain"] for row in rows], [restored])

    def test_asn_sampler_bridge_keeps_exact_review_only_scope(self):
        import json
        from types import SimpleNamespace
        from unittest.mock import patch
        from validate_discovery_artifact import validate
        from build_domain_research_queue import corporate_candidates
        from augment_weekly_vpn_plan import augment
        import csv
        with tempfile.TemporaryDirectory() as root:
            path = pathlib.Path(root)
            reviews = path / "reviews.tsv"
            reviews.write_text("hold.corporate-fixture.net\thold\tmanual\n")
            from locked_geosite_inputs import locked_cli
            args = SimpleNamespace(asn_discovery=locked_cli()[1], asn_policy=path / "policy.tsv",
                asn_prefixes=path / "prefixes.txt", covered_dat=path / "candidate.dat", asn_reviews=reviews,
                ct_day=mod.date(2026, 12, 16))
            graph = mod.DiscoveryGraph([("X", "seed.ru")], {"shared-fixture.net"})
            state = {"schema_version": 1, "asn_cursor": "AS100"}
            good = "api.corporate-fixture.net"
            candidates = [dict(domain=h, asn="AS400", ip="8.8.4.4", group="X", prefix="8.8.4.4/32")
                          for h in (good, good, "hold.corporate-fixture.net", "a.ru", "x.shared-fixture.net",
                                    "covered.corporate-fixture.net", "dev.corporate-fixture.net")]
            response = dict(candidates=candidates, cursor="AS400", dns=8, errors=0)
            cats = {"RU": {"domain_suffix": ["ru"], "domain": ["covered.corporate-fixture.net"]}, "BLOCK": {}}
            rows = []
            actual_run = mod.subprocess.run
            def fixture(command, **kwargs):
                if command[1] == "asn-discovery":
                    return SimpleNamespace(stdout=json.dumps(response))
                return actual_run(command, **kwargs)
            with patch.object(mod.subprocess, "run", side_effect=fixture) as run:
                status = mod.append_asn_observations(rows, graph, state, {"seed.ru": ["8.8.8.8"]}, args, cats)
            self.assertEqual(json.loads(run.call_args_list[0].kwargs["input"])["cursor"], "AS100")
            self.assertEqual(state["asn_cursor"], "AS400")
            self.assertEqual(status["admitted"], 1)
            self.assertEqual([r["domain"] for r in rows], [good])
            self.assertEqual(rows[0]["signals"], "ASN_PTR_FORWARD")
            self.assertNotIn(good, graph.depth)
            self.assertFalse(validate(graph.artifact(), rows, {"seed.ru"}, graph.denylist, state)["authorization"])
            queue = path / "queue.tsv"
            fields = ["domain", "review_priority", "other_dat_categories", "signals", "seeds", "evidence",
                      "matched_core_asns", "dns_checked", "review_decision", "auto_direct"]
            with queue.open("w", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=fields, delimiter="\t", extrasaction="ignore")
                writer.writeheader()
                writer.writerow(dict(rows[0], review_priority="PRIORITY_MANUAL_REVIEW", other_dat_categories="",
                                     review_decision="UNREVIEWED", auto_direct="NO"))
            new = corporate_candidates(queue, core_snapshot={"tag": "latest-geoip-client-v41"},
                                       policy={400: ("CORE_CORPORATE", "X")})
            self.assertEqual(new[good]["matched_core_asns"], ["AS400"])
            self.assertIn("8.8.4.4/32", new[good]["evidence"])
            plan = augment({"targets": []}, cats, {}, set(), {"domains": {}}, new)
            self.assertEqual([(r["host"], r["type"]) for r in plan["targets"]], [(good, "full")])

    def test_native_page_observation_contract(self):
        result = mod.page_observations("seed.ru", "other.example.net",
            ["san.example.net", "*.wild.example.net"],
            {"content-security-policy": "script-src https://static.example.com"},
            b'<link rel="preconnect" href="https://cdn.example.net">')
        self.assertEqual(result["seed"], [["san.example.net", "TLS_SAN", "TLS SAN of seed.ru"]])
        self.assertEqual(result["page"], [
            ["static.example.com", "CSP", "script-src header of other.example.net"],
            ["cdn.example.net", "HTML_PRECONNECT", "preconnect from other.example.net"]])

    def test_policy_and_prefixes_validate_core_only(self):
        with tempfile.TemporaryDirectory() as root:
            d = pathlib.Path(root)
            policy = d / "policy.tsv"
            lines = ["ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE"]
            lines += [f"AS{i}\tCORE_CORPORATE\tGroupA\tFirst-party"
                      for i in range(100, 111)]
            lines += ["AS201\tSHARED_INFRA\tHoster\tShared"]
            policy.write_text("\n".join(lines) + "\n", encoding="utf-8")
            parsed = mod.read_policy(policy)
            prefix = d / "prefixes.txt"
            prefix.write_text("8.8.8.0/24 # AS100,AS201\n", encoding="utf-8")
            p = mod.read_core_prefixes(prefix, parsed)
            self.assertEqual(len(p), 1)
            asns, groups = mod.core_matches(["8.8.8.8", "1.1.1.1"], p, parsed)
            self.assertEqual(asns, ["AS100"])
            self.assertEqual(groups, ["GroupA"])
            prefix.write_text("1.1.1.0/24 # AS201\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                mod.read_core_prefixes(prefix, parsed)

    def test_ru_access_seed_manifest_is_bounded_and_unique(self):
        seeds = mod.load_seeds(ROOT.parent / "data/corporate_discovery_seeds.tsv")
        self.assertEqual(len(seeds), 32)
        self.assertLessEqual(len(seeds), 42)
        hosts = {name: group for group, name in seeds}
        self.assertEqual(len(hosts), len(seeds))
        self.assertEqual(len({group for group, _ in seeds}), 27)
        removed = {
            "belarusbank.by",
            "belapb.by",
            "www.prior.by",
            "www.mts.by",
            "a1.by",
            "www.kufar.by",
            "raschet.by",
            "e-pasluga.by",
            "kaspi.kz",
            "halykbank.kz",
            "forte.kz",
            "www.bcc.kz",
            "kcell.kz",
            "beeline.kz",
            "telecom.kz",
            "egov.kz",
        }
        self.assertTrue(removed.isdisjoint(hosts))
        self.assertFalse(any(group.startswith(("BY ", "KZ ")) for group, _ in seeds))
        self.assertFalse(any(host.startswith("www.") for host in hosts))
        for host in hosts:
            self.assertFalse(mod.excluded_target(host), host)
            for banned in ("habr.com", "4pda.to", "stream.kick.com"):
                self.assertFalse(host == banned or host.endswith("." + banned)
                                 or banned.endswith("." + host), host)
        self.assertEqual(hosts["cdek.ru"], "CDEK")
        self.assertEqual(hosts["rutube.ru"], "RUTUBE")
        self.assertEqual(hosts["nspk.ru"], "NSPK")
        self.assertEqual(hosts["saby.ru"], "Saby")
        self.assertEqual(hosts["basealt.ru"], "BaseALT")
        self.assertEqual(hosts["astralinux.ru"], "Astra Linux")
        self.assertEqual(hosts["disk.yandex.ru"], "Yandex")
        self.assertEqual(hosts["api.disk.yandex.net"], "Yandex")
        self.assertEqual(hosts["seller.ozon.ru"], "Ozon")
        self.assertEqual(hosts["api.selectel.ru"], "Selectel")

    def test_discovery_never_approves_san_or_csp_by_itself(self):
        policy = {100: ("CORE_CORPORATE", "GroupA")}
        prefixes = [(mod.ipaddress.ip_network("8.8.8.0/24"), {100})]

        def fake_probe(host, timeout):
            return (["seed.example.ru", "cdn.foreign.example.com", "*.unsafe.example.org"],
                    {"content-security-policy": "script-src https://api.example.net https://google.com"},
                    b'<link rel="preconnect" href="https://img.example.com"/>')

        def fake_dns(host):
            return ["8.8.8.8"] if host == "api.example.net" else []
        rows, errors, successes, total = mod.discover(
            [("GroupA", "seed.example.ru")], prefixes, policy, 2, 50, 50,
            probe=fake_probe, resolver=fake_dns)
        lookup = {r["domain"]: r for r in rows}
        self.assertEqual((successes, total), (1, 4))
        self.assertEqual(errors, [])
        self.assertNotIn("seed.example.ru", lookup)
        self.assertNotIn("unsafe.example.org", lookup)
        self.assertEqual(lookup["api.example.net"]["matched_core_asns"], "AS100")
        self.assertEqual(lookup["cdn.foreign.example.com"]["matched_core_asns"], "")
        self.assertIn("google.com", lookup)  # It must be reviewed, never auto-imported.


    def test_inventory_is_bounded_dns_only(self):
        probes = []
        resolved = []

        def probe(host, timeout):
            probes.append(host)
            return [], {"content-security-policy": "script-src https://asset.example.com"}, b""

        def resolver(host):
            resolved.append(host)
            return ["8.8.8.8"]

        rows, errors, successes, total = mod.discover(
            [("Group A", "seed.example.ru")], [], {}, 2, 5, 2,
            probe=probe, resolver=resolver, workers=2, max_inventory_dns=1,
            inventory=["asset.example.com", "z.example.com", "a.example.com", "x.example.ru"])
        self.assertEqual(probes, ["seed.example.ru"])
        self.assertEqual(sorted(resolved), ["a.example.com", "asset.example.com"])
        self.assertEqual((successes, total, errors), (1, 1, []))
        self.assertEqual([(x["domain"], x["signals"]) for x in rows],
                         [("a.example.com", "EXTERNAL_INVENTORY"), ("asset.example.com", "CSP")])

    def test_failed_seed_still_reports_dns_inventory(self):
        def fail(host, timeout):
            raise OSError("fixture unreachable")

        rows, errors, successes, _ = mod.discover(
            [("Group A", "seed.example.ru")], [], {}, 2, 5, 2,
            probe=fail, resolver=lambda _: [], inventory=["a.example.com"], max_inventory_dns=1)
        self.assertEqual(len(errors), 1)
        self.assertEqual(successes, 0)
        self.assertEqual(rows[0]["dns_checked"], "yes")
        self.assertEqual(rows[0]["matched_core_asns"], "")


class P01Tests(unittest.TestCase):
    def test_seed_policy_and_rank(self):
        roots = set("ru su by kz xn--90ais xn--80ao21a xn--p1ai moscow tatar xn--80adxhks xn--p1acf xn--d1acj3b xn--c1avg xn--j1aef xn--80aswg xn--80asehdb yandex sber".split())
        self.assertEqual(mod.COMPACT_ROOTS, roots)
        for root in roots:
            self.assertTrue(mod.is_valid_seed("seed." + root))
            self.assertFalse(mod.is_target("seed." + root))
        for host in ("habr.com", "forum.4pda.to", "stream.kick.com"):
            self.assertFalse(mod.is_valid_seed(host))
            self.assertFalse(mod.is_target(host))
        signals = ["TLS_SAN", "CT_SAN", "HTML_PRECONNECT", "CSP", "CSP_REPORT_ONLY"]
        rows = [(s, {"signals": {s}, "seeds": {"s"}}) for s in reversed(signals)]
        self.assertEqual([s for s, _ in sorted(rows, key=mod.rank)], signals)

    def test_san_gets_dns_slot_before_csp(self):
        rows, _, _, _ = mod.discover([("X", "seed.ru")], [], {}, 1, 10, 1,
            probe=lambda *_: (["san.example.net"], {"content-security-policy": "script-src a.example.net"}, b""),
            resolver=lambda _: ["8.8.8.8"])
        self.assertEqual([r["domain"] for r in rows if r["dns_checked"] == "yes"], ["san.example.net"])

    def test_native_seed_metadata_and_partial_status(self):
        # Native Go tests exercise the actual pinned TLS and redirect chain;
        # here assert its consumer retains only the original verified SAN.
        from unittest.mock import patch
        result = dict(sans=["seed.ru", "san.example.net"], headers={
            "x-geosite-seed-ip": "8.8.8.8",
            "x-geosite-probe-warning": "redirect hop 1: OSError",
            "x-geosite-verified-redirect": "",
            "x-geosite-final-url": "https://other.example.net/"}, body="")
        with patch.object(mod, "native_source", return_value=result) as native:
            rows, errors, successes, _ = mod.discover([("X", "seed.ru")], [], {}, 1, 10, 0)
        self.assertEqual(native.call_args.args, ("seed", "seed.ru", 1))
        self.assertIn("denylist", native.call_args.kwargs)
        self.assertIn("icq.com", native.call_args.kwargs["excluded"])
        self.assertEqual(successes, 1)
        self.assertEqual([r["domain"] for r in rows], ["san.example.net"])
        self.assertEqual(mod.collection_status(successes, 1, errors), "partial")
        self.assertTrue(errors[0]["error"].startswith("HTTPS: "))

    def test_covered_san_does_not_consume_dns_or_candidate_budget(self):
        calls = []
        def resolve(host):
            calls.append(host)
            return ["8.8.8.8"]
        rows, _, _, _ = mod.discover([("X", "seed.ru")], [], {}, 1, 3, 2,
            probe=lambda *_: (["covered.example.net", "another.example.net", "new.example.net"],
                {"content-security-policy":"script-src weak.example.net"}, b""),
            resolver=resolve, covered=lambda h: h in {"covered.example.net", "another.example.net"},
            inventory=["covered.example.net", "inventory.example.net"], max_inventory_dns=1)
        self.assertEqual(calls, ["new.example.net", "inventory.example.net"])
        self.assertEqual({r["domain"] for r in rows}, {"new.example.net", "weak.example.net", "inventory.example.net"})

    def test_all_compact_roots_excluded_from_every_source_before_dns(self):
        blocked = ["asset." + root for root in sorted(mod.COMPACT_ROOTS)]
        calls = []
        counts = {}
        def resolve(host):
            calls.append(host)
            return ["8.8.8.8"]
        headers = {"content-security-policy": "script-src " + " ".join(blocked),
                   "content-security-policy-report-only": "img-src " + " ".join(blocked),
                   "x-geosite-verified-redirect": ",".join(blocked)}
        body = "".join('<link rel="preconnect" href="https://' + host + '">'
                       for host in blocked).encode()
        rows, errors, successes, total = mod.discover(
                [("X", "seed.ru")], [], {}, 1, 200, 60,
                probe=lambda *_: (blocked + ["new.example.net", "covered.example.net"], headers, body),
                resolver=resolve, inventory=blocked + ["covered.example.net", "inventory.example.net"],
                max_inventory_dns=25, ct_scheduler=fixture_scheduler(lambda seed: [{"name_value": "\n".join([seed] + blocked + ["ct.example.net"])}]), max_ct=1,
                covered=lambda h: h == "covered.example.net", exclusion_counts=counts)
        self.assertEqual(set(calls), {"new.example.net", "ct.example.net", "inventory.example.net"})
        self.assertEqual({r["domain"] for r in rows}, set(calls))
        self.assertEqual(total, 2)
        self.assertEqual(successes, 1)
        self.assertFalse(errors)
        self.assertEqual(counts, {"compact_roots_skipped": 18, "covered_dns_skipped": 1, "reviewed_policy_skipped": 0})

    def test_retired_and_unregistered_are_not_dns_targets(self):
        blocked = ["ads.icq.com", "ciciq.net", "goicq.org", "sub.showmyip.biz",
                   "xn--d1abkf4ap.fun", "sub.tinkoffdigital.com"]
        counts = {}
        calls = []
        rows, _, _, _ = mod.discover(
                [("X", "seed.ru")], [], {}, 1, 200, 60,
                probe=lambda *_: (blocked + ["keep.example.net"], {}, b""),
                resolver=lambda host: calls.append(host) or ["8.8.8.8"],
                inventory=blocked, max_inventory_dns=25, ct_scheduler=fixture_scheduler(lambda seed: [{"name_value": "\n".join([seed] + blocked)}]), max_ct=1,
                exclusion_counts=counts)
        self.assertEqual(calls, ["keep.example.net"])
        self.assertEqual([r["domain"] for r in rows], calls)
        self.assertEqual(counts["reviewed_policy_skipped"], len(blocked))



if __name__ == "__main__":
    unittest.main()
