"""Test support for exercising native reviewed-input archive/CAS commands."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

from locked_geosite_inputs import (LOCK, SnapshotIntegrityError, SnapshotMissing,
                                   fields, locked_cli, require,
                                   reviewed_tree_cli, v2fly_row)

DATA = "domain-list-community/"
LOCK_ENTRY = LOCK.name
MAX_DATA_BYTES = 16 * 1024 * 1024
STORE_MAX_BYTES = 2 * 1024 * 1024 * 1024


def file_sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def data_paths(tree):
    names = json.loads(reviewed_tree_cli("paths", tree))
    return {DATA + name: Path(tree) / name for name in names}


def data_digest(tree):
    return reviewed_tree_cli("digest", tree).strip()


def verify_data_tree(lock, tree):
    from locked_geosite_inputs import verify_data_tree as verify
    verify(lock, tree)


def checked_snapshot_result(result, raw):
    if result.returncode:
        if result.stdout:
            failure = json.loads(result.stdout)
            if failure["Reason"] == "snapshot_missing":
                raise SnapshotMissing(failure["Message"])
            lock = json.loads(raw)
            row = (v2fly_row(lock) if not failure["Source"] else
                   next(row for row in lock["sources"] if row["name"] == failure["Source"]))
            raise SnapshotIntegrityError(row, failure["Reason"], failure["Message"])
        require(False, result.stderr.decode().strip())
    return json.loads(raw)


def _native(mode, args, lock_path):
    raw = Path(lock_path).read_bytes()
    result = subprocess.run([locked_cli()[1], "reviewed-tree", mode, *map(str, args)],
                            input=raw, capture_output=True)
    return checked_snapshot_result(result, raw)


def create(inputs, tree, output, lock_path=LOCK):
    require(not os.path.lexists(output), "archive destination already exists")
    _native("archive-create", [inputs, tree, lock_path, output], lock_path)


def restore(archive, output, lock_path=LOCK):
    require(not os.path.lexists(output), "restore destination already exists")
    _native("restore-archive", [archive, output], lock_path)


def verify_restored(snapshot, lock_path=LOCK, *, stage_tree=None):
    args = [snapshot] if stage_tree is None else [snapshot, stage_tree]
    return _native("snapshot", args, lock_path)


def store_manifest_path(store, lock_path):
    return Path(store) / "manifests" / (file_sha(lock_path) + ".json")


def store_size(store):
    total = 0
    for folder in ("objects", "manifests"):
        for path in (Path(store) / folder).iterdir():
            require(path.is_file() and not path.is_symlink(), "invalid durable store entry")
            total += path.stat().st_size
    return total


def ingest_store(archive, store, lock_path=LOCK):
    return _native("ingest-archive", [archive, store], lock_path)


def restore_store(store, output, lock_path=LOCK):
    return _native("restore-store", [store, output], lock_path)


# Release CAS tests must exercise the Go transport, never a Python runtime facade.
CAS_REPO = "SpeedeMiner/Geosite-ru-light"
CAS_TAG = "locked-inputs-cas"
CAS_API = f"repos/{CAS_REPO}/releases"
CAS_WORKFLOW = f"{CAS_REPO}/.github/workflows/locked-inputs-cas.yml@refs/heads/main"
CAS_MAX_PACK = MAX_DATA_BYTES + 2 * 1024 * 1024


def restore_release(output, lock_path):
    return _native("restore-release", [output], lock_path)


def upload_snapshot(snapshot, lock_path):
    return _native("release-pack-publish", [snapshot], lock_path)


def seed_release(lock_path, candidate=""):
    result = subprocess.run([locked_cli()[1], "reviewed-tree", "release-seed",
                             str(lock_path), candidate], capture_output=True)
    require(result.returncode == 0, result.stderr.decode().strip())
    return result.stdout


def _encode_varint(value):
    out = bytearray()
    while value > 127:
        out.append((value & 127) | 128)
        value >>= 7
    return bytes(out) + bytes([value])


def _encode_message(field, value):
    return _encode_varint(field * 8 + 2) + _encode_varint(len(value)) + value


def site(name, entries):
    result = _encode_message(1, name.encode())
    for kind, host, extra in entries:
        result += _encode_message(2, b"\x08" + _encode_varint(kind) + _encode_message(2, host.encode()) + extra)
    return _encode_message(1, result)


def legacy_parse_dat(dat):
    import re
    category_re = re.compile(r"[A-Z0-9]+(?:-[A-Z0-9]+)*")
    domain_fields = {2: "domain_suffix", 3: "domain"}
    categories = {}
    for _, raw_site in fields(dat.read_bytes(), {1: 2}):
        category = None
        rules = {field: set() for field in domain_fields.values()}
        for number, value in fields(raw_site, {1: 2, 2: 2}):
            if number == 1:
                if category is not None:
                    raise ValueError("duplicate category name field")
                category = value.decode("ascii")
                continue
            row = list(fields(value, {1: 0, 2: 2}))
            domain = dict(row)
            field = domain_fields.get(domain.get(1, 0))
            host = domain.get(2, b"").decode("utf-8")
            if len(domain) != len(row) or field is None or not host:
                raise ValueError(f"invalid or unsupported GeoSite rule in {category}: {host!r}")
            if host in rules[field]:
                raise ValueError(f"duplicate {field} rule in {category}: {host!r}")
            rules[field].add(host)
        if category is None or not category_re.fullmatch(category) or category in categories:
            raise ValueError(f"invalid or duplicate GeoSite category: {category!r}")
        if not any(rules.values()):
            raise ValueError(f"empty GeoSite category: {category}")
        categories[category] = {field: sorted(hosts) for field, hosts in rules.items() if hosts}
    if not {"RU", "BLOCK"} <= categories.keys():
        raise ValueError("GeoSite Light DAT must contain RU and BLOCK")
    return categories


# Wave 4 test fixture helpers for test_journal_release.py (deleted in Wave 6).
_W4_TEST_SOURCES = {'test_parking_retirement_plan': 'import unittest\nfrom parking_retirement_plan import shadow_plan\nfrom test_parking_lifecycle import cycle,row\nfrom parking_lifecycle import update_parking\nfrom domain_verification_state import verified_cycle\nfrom locked_geosite_inputs import CATEGORIES\n\nclass ParkingPlanTest(unittest.TestCase):\n    def fixture(self):\n        r=None\n        for i,day in enumerate(("2026-12-01","2026-12-10","2026-12-19")):\n            c=cycle(day,i+1);n=row(c)\n            update_parking(n,r,c,eligible=True,continuous=bool(r),verify=verified_cycle)\n            r=n\n        host="old.example.net"\n        r.update(domain=host,rule_type="full:",source="unknown_rotation",\n                 published_rule=True,consecutive_success_cycles=0,consecutive_failure_cycles=0,\n                 last_checked_at=r["parking_last_seen_at"])\n        r["parking_scope"]=dict(cycle_key=r["cycle_key"],run_id=r["last_run_id"],registration=dict(\n            registrable_domain="example.net",status="registered",\n            dns=dict(status="delegated",answers=[dict(ns="ns.test.net",ip="1.1.1.1",rcode="NOERROR",ns_referral=True)]),\n            rdap=dict(status="registered",http=200,url="https://rdap.example.net/domain/example.net")))\n        s=dict(schema_version=2,domains={host:r})\n        cats={k:dict(domain=[],domain_suffix=[]) for k in CATEGORIES}\n        cats["RU"]["domain"]=[host,"api."+host]\n        return s,cats,host\n\n    def plan(self,s,c,**kwargs):\n        options=dict(golden=(),root_for=lambda h:"example.net",sources=lambda h:["local/ru.txt"])\n        options.update(kwargs)\n        return shadow_plan(s,c,{},set(),dict(schema_version=1,domains={}),"2026-12-19",**options)\n\n    def test_exact_shadow_only(self):\n        s,c,h=self.fixture()\n        p=self.plan(s,c)\n        self.assertFalse(p["authorization"])\n        self.assertEqual(p["proposals"][0]["rule"],"full:"+h)\n        self.assertEqual(p["proposals"][0]["registry_entry"]["next_review_on"],"2027-01-02")\n        self.assertEqual(p["holds"],[])\n\n    def test_suffix_and_protected_hold(self):\n        s,c,h=self.fixture()\n        self.assertEqual(self.plan(s,c,golden=[h])["holds"][0]["reason"],"parking_protected_or_reviewed")\n        self.assertEqual(self.plan(s,c,sources=lambda h:[])["holds"][0]["reason"],"parking_missing_original_sources")\n        c["RU"]["domain_suffix"]=["example.net"]\n        self.assertEqual(self.plan(s,c)["holds"][0]["reason"],"parking_not_exact_published_or_covered_by_parent")\n        s["domains"][h]["rule_type"]="domain:"\n        self.assertEqual(self.plan(s,c)["holds"][0]["reason"],"parking_suffix_requires_scope_review")\n\n    def test_fingerprint_mismatch_and_staleness(self):\n        s,c,h=self.fixture()\n        s["domains"][h]["parking_receipts"][0]["asns"]["123"]["parking"]["fingerprints"]=["expired_ru"]\n        self.assertFalse(self.plan(s,c)["proposals"])\n        s["domains"][h]["cycle_key"]="2026-12-18"\n        self.assertEqual(self.plan(s,c)["holds"][0]["reason"],"parking_stale_cycle")\n\n    def test_scope_requires_fresh_independent_registry(self):\n        s,c,h=self.fixture()\n        r=s["domains"][h]\n        r["parking_scope"]["registration"].pop("rdap")\n        self.assertEqual(self.plan(s,c)["holds"][0]["reason"],"parking_scope_requires_fresh_dns_and_rdap")\n        s,c,h=self.fixture()\n        s["domains"][h]["parking_scope"]["cycle_key"]="2026-12-18"\n        self.assertFalse(self.plan(s,c)["proposals"])\n', 'test_parking_recovery': 'import unittest\nfrom copy import deepcopy\nimport test_parking_transaction as _tx_mod\nfrom apply_auto_promotion import mark_applied\nfrom parking_recovery import due_hosts,record,validate_state,shadow_plan\nfrom locked_geosite_inputs import CATEGORIES\n\nclass RecoveryTest(unittest.TestCase):\n    def fixture(self):\n        s,h,p=_tx_mod.ParkingTransactionTest().fixture()\n        s=mark_applied(s,p,"b"*40)\n        entry=p["exclusions"][0]["registry_entry"]\n        reg=dict(schema_version=1,domains={h:entry})\n        return s,reg,h\n\n    def observe(self,s,reg,h,day,run,positive=True,reason=True,override=None):\n        verdict=override or ("ALIVE_RU" if positive else "PARKED")\n        asns={str(n):dict(verdict=verdict,dns=True,tls=True,ip="1.1.1.1",exit_ip=ip,sha256="b"*64,final_host=h,http=200,error=None,tls_trust_store="system")\n              for n,ip in [(123,"8.8.8.8"),(456,"9.9.9.9")]}\n        report=dict(event="schedule",cycle_key=day,evidence_contract=2,source_sha="c"*40,\n                    plan_sha256="d"*64,source_run=str(run))\n        r=dict(host=h,rule_type="full",published_rule=False,utls_complete=True,retirement_operation_id=reg["domains"][h]["operation_id"],\n               last_checked_at=day+"T01:00:00+00:00",verdict=verdict,asn_verdicts={a:verdict for a in asns},\n               cycle_evidence=asns,direct_reasons=["direct_traffic_candidate"] if reason else [])\n        return record(s,reg,report,r,seeds=set(),traffic={h:"documented current DIRECT"})\n\n    def test_due_and_two_cycles_preserve_applied_history(self):\n        s,reg,h=self.fixture();original=deepcopy(s["domains"][h])\n        self.assertEqual(due_hosts(reg,s,"2027-01-01"),[])\n        self.assertEqual(due_hosts(reg,s,"2027-01-02"),[h])\n        self.assertTrue(self.observe(s,reg,h,"2027-01-02",10))\n        self.assertFalse(self.observe(s,reg,h,"2027-01-02",10))\n        self.assertEqual(due_hosts(reg,s,"2027-01-03"),[h])\n        self.assertTrue(self.observe(s,reg,h,"2027-01-03",11))\n        validate_state(s)\n        self.assertEqual(s["recovery_observations"][h]["status"],"ready_for_recovery")\n        self.assertEqual(s["domains"][h],original)\n        cats={k:dict(domain=[],domain_suffix=[]) for k in CATEGORIES}\n        p=shadow_plan(reg,s,cats,{},set(),"2027-01-03",seeds=set(),traffic={h:"current"})\n        self.assertFalse(p["authorization"])\n        self.assertEqual(p["proposals"][0]["rule"],"full:"+h)\n        self.assertFalse(shadow_plan(reg,s,cats,{},set(),"2027-01-03",seeds=set(),traffic={})["proposals"])\n        self.assertFalse(shadow_plan(reg,s,cats,{},set(),"2027-01-04",seeds=set(),traffic={h:"current"})["proposals"])\n\n    def test_negative_or_no_relevance_resets_and_defers(self):\n        for positive,reason in [(False,True),(True,False)]:\n            s,reg,h=self.fixture()\n            self.observe(s,reg,h,"2027-01-02",10)\n            self.observe(s,reg,h,"2027-01-03",11,positive=positive,reason=reason)\n            validate_state(s)\n            self.assertEqual(s["recovery_observations"][h]["status"],"retired_waiting")\n            self.assertEqual(due_hosts(reg,s,"2027-01-16"),[])\n            self.assertEqual(due_hosts(reg,s,"2027-01-17"),[h])\n\n    def test_infra_is_not_recovery(self):\n        s,reg,h=self.fixture()\n        self.observe(s,reg,h,"2027-01-02",10,override="INFRA_EXPECTED")\n        self.assertEqual(s["recovery_observations"][h]["status"],"retired_waiting")\n\n    def test_state_update_matches_registry_record(self):\n        from domain_verification_state import update\n        s,reg,h=self.fixture()\n        expected=deepcopy(s)\n        self.observe(expected,reg,h,"2027-01-02",10)\n        asns={str(n):dict(verdict="ALIVE_RU",dns=True,tls=True,ip="1.1.1.1",\n              exit_ip=ip,sha256="b"*64,final_host=h,http=200,error=None,tls_trust_store="system")\n              for n,ip in [(123,"8.8.8.8"),(456,"9.9.9.9")]}\n        row=dict(host=h,cohort="retired_recovery",rule_type="full",published_rule=False,\n                 utls_complete=True,retirement_operation_id=reg["domains"][h]["operation_id"],\n                 last_checked_at="2027-01-02T01:00:00+00:00",verdict="ALIVE_RU",\n                 asn_verdicts={a:"ALIVE_RU" for a in asns},cycle_evidence=asns,\n                 direct_reasons=["direct_traffic_candidate"])\n        report=dict(schema_version=2,event="schedule",cycle_key="2027-01-02",evidence_contract=2,\n                    source_sha="c"*40,plan_sha256="d"*64,source_run="10",errors=[],skipped=[],\n                    targets=1,utls_complete=1,rows=[row])\n        updated,changed=update(s,report,lambda _:None,retirement_registry=reg,seeds=set(),\n                               traffic={h:"documented current DIRECT"})\n        self.assertEqual(changed,[h])\n        self.assertEqual(updated["recovery_observations"],expected["recovery_observations"])\n        self.assertNotIn("recovery_observations",s)\n', 'test_parking_transaction': 'import unittest\nfrom pathlib import Path\nfrom tempfile import TemporaryDirectory\nfrom copy import deepcopy\nfrom unittest.mock import patch\nimport test_parking_retirement_plan as _plan_mod\nfrom parking_transaction import materialize,validate_operation\nfrom apply_auto_promotion import apply_files,mark_applied,mutation_paths\nfrom retired_domains import read,PATH\n\nclass ParkingTransactionTest(unittest.TestCase):\n    def fixture(self):\n        f=_plan_mod.ParkingPlanTest()\n        s,c,h=f.fixture()\n        sources=["data/v11-approved-effective-ru.txt","local/ru.txt"]\n        candidate=f.plan(s,c,sources=lambda _:sources)["proposals"][0]\n        op=materialize(candidate)\n        receipt=dict(cycle_key="2026-12-19",base_main="a"*40,blocked_by_cap=False,promotions=[],exclusions=[op])\n        return s,h,receipt\n\n    def files(self,root,h):\n        for p in (root/"local",root/"data"): p.mkdir()\n        (root/"local/ru.txt").write_text("full:"+h+"\\nfull:api."+h+"\\n")\n        (root/"data/v11-approved-effective-ru.txt").write_text("full:"+h+"\\nfull:api."+h+"\\n")\n        (root/PATH).write_text(\'{"schema_version":1,"domains":{}}\\n\')\n\n    def test_typed_apply_and_state(self):\n        s,h,p=self.fixture()\n        with TemporaryDirectory() as d:\n            root=Path(d); self.files(root,h)\n            self.assertEqual(mutation_paths(p),{"local/ru.txt","data/v11-approved-effective-ru.txt",str(PATH)})\n            apply_files(root,p)\n            self.assertEqual((root/"local/ru.txt").read_text(),"full:api."+h+"\\n")\n            self.assertEqual(read(root/PATH)["domains"][h],p["exclusions"][0]["registry_entry"])\n            with self.assertRaises(ValueError): apply_files(root,p)\n        target=mark_applied(s,p,"b"*40)\n        r=target["domains"][h]\n        self.assertEqual(r["quarantine_status"],"excluded")\n        self.assertFalse(r["parking_shadow_only"])\n        self.assertEqual(r["retirement_operation_id"],p["exclusions"][0]["registry_entry"]["operation_id"])\n        self.assertEqual(s["domains"][h]["quarantine_status"],"ready_for_parked_exclusion")\n\n    def test_single_current_receipt_parking_and_closure(self):\n        from test_maintenance_closure import receipt as closure_receipt\n        from test_parking_lifecycle import cycle as parking_receipt\n        from parking_lifecycle import update_parking, validate_parking\n        from domain_verification_state import verified_cycle\n        for evidence,reason in ((parking_receipt,"confirmed_parked"),(closure_receipt,"confirmed_service_closed")):\n            with self.subTest(reason=reason):\n                f=_plan_mod.ParkingPlanTest();s,c,h=f.fixture()\n                proof=evidence("2026-12-19",3);r=s["domains"][h]\n                for key in ("parking_receipts","consecutive_parking_cycles","parking_first_seen_at","parking_last_seen_at"):\n                    r.pop(key)\n                r["last_status"]=proof["verdict"]\n                update_parking(r,None,proof,eligible=True,continuous=False,verify=verified_cycle)\n                validate_parking(r,verified_cycle)\n                self.assertEqual(r["parking_receipts"],[proof])\n                sources=["data/v11-approved-effective-ru.txt","local/ru.txt"]\n                candidate=f.plan(s,c,sources=lambda _:sources)["proposals"][0]\n                op=materialize(candidate)\n                self.assertEqual(op["registry_entry"]["reason"],reason)\n                p=dict(cycle_key="2026-12-19",base_main=proof["source_sha"],blocked_by_cap=False,promotions=[],exclusions=[op])\n                with TemporaryDirectory() as d:\n                    root=Path(d);self.files(root,h);apply_files(root,p)\n                    self.assertEqual((root/"local/ru.txt").read_text(),"full:api."+h+"\\n")\n                    self.assertEqual(read(root/PATH)["domains"][h]["reason"],reason)\n                applied=mark_applied(s,p,"b"*40)\n                self.assertEqual(applied["domains"][h]["quarantine_status"],"excluded")\n                validate_parking(applied["domains"][h],verified_cycle)\n                # A missing second proof or wrong cycle cannot authorize the operation.\n                invalid=deepcopy(r);invalid["parking_receipts"][0]["asns"].pop("456")\n                with self.assertRaises(ValueError): validate_parking(invalid,verified_cycle)\n                stale=deepcopy(r);stale["last_run_id"]="4"\n                self.assertFalse(f.plan(dict(s,domains={h:stale}),c,sources=lambda _:sources)["proposals"])\n\n    def test_native_mutation_preflights_all_paths_and_registry_before_writes(self):\n        from apply_auto_promotion import UNREGISTERED, FULL_LOSSES\n        _,h,receipt=self.fixture()\n        receipt["exclusions"].append(dict(host="gone.example.net",rule="full:gone.example.net"))\n        with TemporaryDirectory() as d:\n            root=Path(d);self.files(root,h)\n            for name,content in ((UNREGISTERED,\'var domains = [...]string{\\n}\\n\'),\n                                 (FULL_LOSSES,\'var autoVerifiedFullLosses = [...]string{\\ninvalid\\n}\\n\')):\n                path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text(content)\n            before={name:(root/name).read_bytes() for name in mutation_paths(receipt)}\n            with self.assertRaises(ValueError):\n                apply_files(root,receipt)\n            self.assertEqual(before,{name:(root/name).read_bytes() for name in before})\n            for bad in ({"README.md":"unexpected"},dict.fromkeys(before,"invalid registry")):\n                with patch("apply_auto_promotion.journal.journal_release",return_value=bad):\n                    with self.assertRaises(ValueError):\n                        apply_files(root,receipt)\n                self.assertEqual(before,{name:(root/name).read_bytes() for name in before})\n\n    def test_tampering_and_source_scope(self):\n        s,h,p=self.fixture()\n        op=p["exclusions"][0]\n        with self.assertRaises(ValueError): validate_operation(op,s["domains"][h],p["cycle_key"],base_main="c"*40)\n        corrupt=deepcopy(p); corrupt["exclusions"][0]["registry_entry"]["evidence_sha256"]="f"*64\n        with self.assertRaises(ValueError): mark_applied(s,corrupt,"b"*40)\n        with TemporaryDirectory() as d:\n            root=Path(d);self.files(root,h)\n            (root/"local/ru.txt").write_text("domain:"+h+"\\n")\n            with self.assertRaises(ValueError): apply_files(root,p)\n            self.assertEqual(read(root/PATH)["domains"],{})\n            self.assertEqual((root/"local/ru.txt").read_text(),"domain:"+h+"\\n")\n\nif __name__=="__main__":\n    unittest.main()\n', 'test_parking_recovery_transaction': '"""Local Git replay tests: no external network or production ref writes."""\nimport unittest\nfrom copy import deepcopy\nfrom pathlib import Path\nfrom tempfile import TemporaryDirectory\nimport os\nimport json\nimport subprocess\n\nimport test_parking_recovery as _recovery_mod\nimport test_parking_retirement_plan as _plan_mod\nimport test_parking_transaction as _tx_mod\nfrom parking_transaction import materialize as retirement_materialize\nfrom parking_recovery_transaction import materialize,validate_operation,applied_matches\nfrom parking_recovery import shadow_plan,due_hosts\nfrom apply_auto_promotion import apply_files,mark_applied,mutation_paths,state_commit,digest,reconcile_receipts\nfrom retired_domains import read,PATH\nfrom locked_geosite_inputs import CATEGORIES\nimport promotion_transaction_journal as journal\n\nclass RecoveryTransactionTest(unittest.TestCase):\n    def ready(self,state,registry,h,base="c"*40):\n        f=_recovery_mod.RecoveryTest()\n        f.observe(state,registry,h,"2027-01-02",10)\n        f.observe(state,registry,h,"2027-01-03",11)\n        state["recovery_observations"][h]["receipts"][-1]["source_sha"]=base\n        cats={k:dict(domain=[],domain_suffix=[]) for k in CATEGORIES}\n        p=shadow_plan(registry,state,cats,{},set(),"2027-01-03",seeds=set(),traffic={h:"current"})\n        return materialize(p["proposals"][0],state,registry["domains"][h])\n\n    def test_retire_restore_roundtrip_and_tamper(self):\n        f=_tx_mod.ParkingTransactionTest(); state,h,retire=f.fixture()\n        with TemporaryDirectory() as d:\n            root=Path(d);f.files(root,h)\n            apply_files(root,retire);state=mark_applied(state,retire,"b"*40)\n            reg=read(root/PATH)\n            op=self.ready(state,reg,h)\n            p=dict(cycle_key="2027-01-03",base_main="c"*40,blocked_by_cap=False,promotions=[op],exclusions=[])\n            self.assertEqual(mutation_paths(p),{"local/ru.txt","data/v11-approved-effective-ru.txt",str(PATH)})\n            with self.assertRaises(ValueError):\n                validate_operation(op,state,p["cycle_key"],base_main="d"*40)\n            with self.assertRaises(ValueError):\n                validate_operation(op,state,p["cycle_key"],seeds=set(),traffic={})\n            corrupt=deepcopy(p);corrupt["promotions"][0]["recovery_event"]["evidence_sha256"]="f"*64\n            with self.assertRaises(ValueError): apply_files(root,corrupt)\n            self.assertEqual(read(root/PATH),reg)\n            with self.assertRaises(ValueError): mark_applied(state,corrupt,"d"*40)\n            original=deepcopy(state["domains"][h])\n            apply_files(root,p);target=mark_applied(state,p,"d"*40)\n            entry=read(root/PATH)["domains"][h]\n            self.assertEqual(entry["status"],"restored")\n            self.assertEqual(entry["history"],[op["recovery_event"]])\n            self.assertEqual(entry["operation_id"],reg["domains"][h]["operation_id"])\n            self.assertIn("full:"+h,(root/"local/ru.txt").read_text().splitlines())\n            self.assertIn("full:api."+h,(root/"local/ru.txt").read_text().splitlines())\n            self.assertEqual(target["domains"][h],original)\n            self.assertTrue(applied_matches(target,op,"d"*40))\n            self.assertFalse(applied_matches(target,op,"e"*40))\n            self.assertEqual(due_hosts(read(root/PATH),target,"2027-02-01"),[])\n            with self.assertRaises(ValueError): apply_files(root,p)\n            with self.assertRaises(ValueError): mark_applied(target,p,"e"*40)\n\n    def git(self,*args):\n        return subprocess.check_output(["git",*args],text=True,stderr=subprocess.STDOUT).strip()\n\n    def receipt(self,state,tip,base,cycle,promotions,exclusions):\n        return dict(schema_version=1,cycle_key=cycle,base_main=base,state_tip=tip,state_sha256=digest(state),\n                    dry_run=False,validation="full_build_and_semantic_gate_passed",validated_dat_sha256="a"*64,\n                    blocked_by_cap=False,previous_cycle_usage={"promotions":0,"exclusions":0},\n                    promotions=promotions,exclusions=exclusions)\n\n    def main_commit(self,receipt):\n        apply_files(Path.cwd(),receipt)\n        path=Path(journal.RECEIPT_DIR)/(receipt["state_tip"]+".json")\n        path.parent.mkdir(parents=True,exist_ok=True)\n        path.write_bytes(journal.canonical(receipt))\n        self.git("add",*sorted(mutation_paths(receipt)),str(path))\n        self.git("commit","-m","fixture apply")\n        return self.git("rev-parse","HEAD"),str(path)\n\n    def test_two_historical_receipts_and_exact_git_replay(self):\n        old=os.getcwd()\n        with TemporaryDirectory() as d:\n            os.chdir(d)\n            try:\n                self.git("init","-b","main");self.git("config","user.name","fixture");self.git("config","user.email","fixture@example.net")\n                s,c,h=_plan_mod.ParkingPlanTest().fixture()\n                _tx_mod.ParkingTransactionTest().files(Path.cwd(),h)\n                Path("data/auto-direct-traffic-candidates.tsv").write_text(h+"\\tdocumented current DIRECT traffic policy\\n")\n                self.git("add",".");self.git("commit","-m","base")\n                base=self.git("rev-parse","HEAD")\n                s["domains"][h]["parking_receipts"][-1]["source_sha"]=base\n                tip=state_commit(base,s)\n                candidate=_plan_mod.ParkingPlanTest().plan(s,c,sources=lambda _:["data/v11-approved-effective-ru.txt","local/ru.txt"])["proposals"][0]\n                p=self.receipt(s,tip,base,"2026-12-19",[],[retirement_materialize(candidate)])\n                main,path=self.main_commit(p)\n                retired=mark_applied(s,p,main);retired_tip=state_commit(tip,retired)\n                record=dict(base_main=base,target_main=main,base_state=tip,target_state=retired_tip,cycle=p["cycle_key"],event="schedule")\n                journal.validate_exact_transition(record,p,path)\n                self.assertEqual(reconcile_receipts(main,retired)[p["cycle_key"]]["exclusions"],1)\n                observed=deepcopy(retired);op=self.ready(observed,read(PATH),h,main)\n                observed_tip=state_commit(retired_tip,observed)\n                recovery=self.receipt(observed,observed_tip,main,"2027-01-03",[op],[])\n                recovered_main,recovered_path=self.main_commit(recovery)\n                recovered=mark_applied(observed,recovery,recovered_main)\n                recovered_tip=state_commit(observed_tip,recovered)\n                record=dict(base_main=main,target_main=recovered_main,base_state=observed_tip,target_state=recovered_tip,cycle=recovery["cycle_key"],event="schedule")\n                journal.validate_exact_transition(record,recovery,recovered_path)\n                usage=reconcile_receipts(recovered_main,recovered)\n                self.assertEqual(usage[p["cycle_key"]]["exclusions"],1)\n                self.assertEqual(usage[recovery["cycle_key"]]["promotions"],1)\n                bad=deepcopy(recovery);bad["promotions"][0]["registry_entry_sha256"]="f"*64\n                with self.assertRaises(ValueError): journal.validate_exact_transition(record,bad,recovered_path)\n                # Any additional tracked mutation, even with correct State,\n                # is outside the allowed typed operation.\n                Path("foreign.txt").write_text("unexpected")\n                self.git("add","foreign.txt");self.git("commit","--amend","--no-edit")\n                wrong=self.git("rev-parse","HEAD")\n                bad_state=mark_applied(observed,recovery,wrong)\n                wrong_tip=state_commit(observed_tip,bad_state)\n                with self.assertRaises(ValueError): journal.validate_exact_transition(dict(record,target_main=wrong,target_state=wrong_tip),recovery,recovered_path)\n                self.git("reset","--hard",recovered_main)\n                reg=read(PATH);reg["domains"][h]["status"]="retired";reg["domains"][h]["history"]=[]\n                PATH.write_text(json.dumps(reg))\n                self.git("add",str(PATH));self.git("commit","-m","unreceipted registry rollback")\n                with self.assertRaisesRegex(ValueError,"registry diverges"): reconcile_receipts(self.git("rev-parse","HEAD"),recovered)\n                missing=deepcopy(recovered);del missing["recovery_applied"][op["operation_id"]]\n                with self.assertRaises(ValueError): reconcile_receipts(recovered_main,missing)\n                # Replay a complete new retirement generation using real Git\n                # commits and a freshly observed State, not copied old proof.\n                self.git("reset","--hard",recovered_main)\n                from test_repeat_parking import RepeatParkingTest\n                from parking_retirement_plan import shadow_plan as retirement_plan\n                reg=read(PATH);second=deepcopy(recovered)\n                day="2027-01-04"\n                second=RepeatParkingTest().observe(second,reg,h,day,100,source_sha=recovered_main)\n                second_tip=state_commit(recovered_tip,second)\n                self.assertEqual(reconcile_receipts(recovered_main,second),usage)\n                cats={k:dict(domain=[],domain_suffix=[]) for k in CATEGORIES};cats["RU"]["domain"]=[h,"api."+h]\n                candidate=retirement_plan(second,cats,{},set(),reg,day,root_for=lambda _:"example.net",\n                    sources=lambda _:["data/v11-approved-effective-ru.txt","local/ru.txt"])["proposals"][0]\n                again=self.receipt(second,second_tip,recovered_main,day,[],[retirement_materialize(candidate)])\n                again_main,again_path=self.main_commit(again)\n                again_state=mark_applied(second,again,again_main);again_tip=state_commit(second_tip,again_state)\n                again_record=dict(base_main=recovered_main,target_main=again_main,base_state=second_tip,target_state=again_tip,cycle=day,event="schedule")\n                journal.validate_exact_transition(again_record,again,again_path)\n                counts=reconcile_receipts(again_main,again_state)\n                self.assertEqual(counts[day]["exclusions"],1)\n                self.assertEqual(len(read(PATH)["completed"][h]),1)\n                self.assertEqual(again_state["retirement_archive"][op["operation_id"]],retired["domains"][h])\n            finally:\n                os.chdir(old)\n\nif __name__=="__main__":\n    unittest.main()\n'}
_W4_TEST_CACHE = {}


def w4_test(name):
    import sys
    import types
    from locked_geosite_inputs import _W4_SOURCES, w4
    if name in _W4_TEST_CACHE:
        return _W4_TEST_CACHE[name]
    mod = types.ModuleType("_w4t_" + name)
    mod.__file__ = str(Path(__file__).resolve())
    _W4_TEST_CACHE[name] = mod
    for k in _W4_SOURCES:
        w4(k)
    for dep in _W4_TEST_SOURCES:
        if dep != name and dep not in _W4_TEST_CACHE:
            if f"import {dep}" in _W4_TEST_SOURCES[name] or f"from {dep} import" in _W4_TEST_SOURCES[name]:
                w4_test(dep)
    prev = {}
    for k in list(_W4_SOURCES) + list(_W4_TEST_SOURCES):
        prev[k] = sys.modules.get(k)
    for k in _W4_SOURCES:
        sys.modules[k] = w4(k)
    for k, m in _W4_TEST_CACHE.items():
        sys.modules[k] = m
    try:
        exec(compile(_W4_TEST_SOURCES[name], f"<w4t:{name}>", "exec"), mod.__dict__)
    finally:
        for k, v in prev.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v
    return mod
