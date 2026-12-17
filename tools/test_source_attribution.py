import unittest
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from test_build_geosite_srs import legacy_parse_dat as parse_dat
from routing_assertions import CATEGORIES
from test_build_geosite_srs import site


# Independent legacy oracle, retained only for parity tests.
def covered(host,rules,root=False):
    return (not root and host in rules.get("domain",())) or any(
        host==suffix or host.endswith("."+suffix) for suffix in rules.get("domain_suffix",()))


def delta(a,b):
    return sorted(kind+":"+host for field,kind in (("domain","full"),("domain_suffix","domain"))
                  for host in a.get(field,()) if not covered(host,b,field=="domain_suffix"))


class AttributionTest(unittest.TestCase):
    def test_label_boundary_and_types(self):
        old={"domain":["a.example.com","notexample.net"],"domain_suffix":["example.net"]}
        new={"domain":["example.net"],"domain_suffix":["example.com"]}
        self.assertEqual(delta(old,new),["domain:example.net","full:notexample.net"])
        self.assertFalse(covered("notexample.com",{"domain_suffix":["example.com"]}))
        self.assertFalse(covered("example.net",{"domain":["example.net"]},True))


    def test_parallel_isolated_outputs_and_sequential_equivalence(self):
        import os
        from unittest.mock import patch
        import audit_source_attribution as audit
        from locked_geosite_inputs import locked_cli
        _, binary = locked_cli()
        lock=json.loads((Path(__file__).resolve().parents[1]/"data/geosite-inputs.lock.json").read_text())

        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            previous=Path.cwd()
            os.chdir(root)
            try:
                files={key:root/name for key,name in (
                    ("CATEGORY_FILE","categories"),("HYDRA_APPEND_FILE","hydra"),
                    ("LOCAL_RU_INPUT_FILE","ru.txt"),("LOCAL_BLOCK_INPUT_FILE","block"),
                    ("RU_APPROVED_MANIFEST","approved"))}
                for path in files.values():
                    path.write_text("fixture\n")
                manifest="".join(name+"|category-ru\n" for name in audit.DAT_NAMES[1:] if name!="digne")
                files["CATEGORY_FILE"].write_text(manifest)
                (root/"v2fly-corporate-extra-domains.txt").write_text("fixture\n")
                tree=root/"domain-list-community"
                (tree/"data").mkdir(parents=True)
                (tree/"LICENSE").write_text("fixture license\n")
                (tree/"data/category-ru").write_text("example.org\n")
                tree_digest=subprocess.check_output([binary,"reviewed-tree","digest",tree],text=True).strip()
                lock["domain_list_community"].update(revision="a"*40,archive_tree_sha256=tree_digest)
                (root/"data").mkdir()
                (root/"data/geosite-inputs.lock.json").write_text(json.dumps(lock))
                baseline=root/"baseline.dat"
                parts=[site(name, [(3, "example.org", b"")] +
                            ([(3,"second.example.org",b""),(3,"third.example.org",b"")] if name=="RU" else []))
                       for name in sorted(CATEGORIES)]
                control=b"".join(parts)
                reordered=b"".join(reversed(parts))
                baseline.write_bytes(control)
                (root/"reordered.dat").write_bytes(reordered)
                (root/"lost.dat").write_bytes(control.replace(
                    site("RU",[(3,"example.org",b""),(3,"second.example.org",b""),(3,"third.example.org",b"")]),
                    site("RU",[(3,"example.org",b""),(3,"second.example.org",b"")])))
                source_env={}
                for name,url,output in (
                    ("runetfreedom","GEOSITE_URL","INPUT_FILE"),
                    ("hydra","HYDRA_GEOSITE_URL","HYDRA_INPUT_FILE"),
                    ("grimbird","GRIMBIRD_GEOSITE_URL","GRIMBIRD_INPUT_FILE"),
                    ("mvrvntn","MVR_GEOSITE_URL","MVR_INPUT_FILE"),
                    ("yularzhi","YULARZHI_GEOSITE_URL","YULARZHI_INPUT_FILE"),
                    ("kirill","KIRILL_GEOSITE_URL","KIRILL_INPUT_FILE"),
                    ("davoyan","DAVOYAN_LEGACY_URL","DAVOYAN_LEGACY_INPUT_FILE"),
                    ("w1zardz","W1ZARDZ_RU_DIRECT_URL","W1ZARDZ_RU_DIRECT_INPUT_FILE"),
                    ("kyoresuas","KYORESUAS_RU_STANDARD_URL","KYORESUAS_RU_STANDARD_INPUT_FILE"),
                ):
                    p=root/(name+".source")
                    p.write_bytes(name.encode())
                    source_env[url]="https://example.org/"+name
                    source_env[output]=p.name
                filter_bin=root/"filter"
                filter_bin.write_text('''#!/bin/sh
set -eu
[ "$1" = build ] && [ "$#" = 17 ]
report="${16}"
output="${17}"
dir=${output%/*}
name=${dir##*/}
parent=${dir%/*}
label=${parent##*/}
[ "${RU_SUPPRESSED_ROOTS_REPORT%/*}" = "$dir" ]
[ "${report%/*}" = "$dir" ]
[ "$MIN_RU_RULES" = 1 ]
case "$RU_APPROVED_MANIFEST" in /*) ;; *) exit 1;; esac
seen="seen/$label-$name"
(set -C; : > "$seen")
if [ "$label" = primary ]; then
    case "$name" in
        runetfreedom) other=hydra;;
        hydra) other=runetfreedom;;
        *) other=;;
    esac
    if [ -n "$other" ]; then
        i=0
        while [ ! -f "seen/primary-$other" ]; do
            [ "$i" -lt 500 ]; i=$((i+1)); sleep .01
        done
    fi
fi
case "$name" in
    control|digne) raw=baseline.dat;;
    w1zardz) raw=lost.dat;;
    *) raw=reordered.dat;;
esac
case "${FAKE_MODE:-}:$label:$name" in
    serial:reference:*) if [ "$raw" = baseline.dat ]; then raw=reordered.dat; else raw=baseline.dat; fi;;
    changed:*:local) printf 'changed input' > runetfreedom.source;;
    category:*:local) mkdir -p local/categories; printf 'domain:example.org\\n' > local/categories/new.txt;;
    control:*:control) raw=reordered.dat;;
    build:*:local) exit 1;;
esac
cp "$raw" "$output"
printf '%s' "$name" > "$RU_SUPPRESSED_ROOTS_REPORT"
printf '%s' "$name" > "$report"
''')
                filter_bin.chmod(0o700)
                seen=root/"seen"
                seen.mkdir()
                def evaluate(mode="", delta=Path(binary), **kwargs):
                    for file in seen.iterdir():
                        file.unlink()
                    with patch.dict(os.environ,{"FAKE_MODE":mode}):
                        return audit.run(filter_bin,delta,baseline,"locked",workers=2,**kwargs)
                with patch.dict(os.environ,{**source_env,**{k:str(v) for k,v in files.items()}}):
                    report=root/"report.json"
                    result=evaluate(compare_sequential=True,report=report)
                    self.assertEqual(result["v2fly_revision"],"a"*40)
                    for row in result["rows"]:
                        self.assertEqual(row["unique_loss_pct"],round(100*row["ru_lost"]/result["ru_rules"],4))
                    self.assertEqual(report.read_bytes(),(json.dumps(result,indent=2,sort_keys=True)+"\n").encode())
                    self.assertEqual([r["source"] for r in result["rows"]],list(audit.NAMES))
                    self.assertEqual(len(list(seen.iterdir())),2*len(audit.NAMES))
                    self.assertTrue(next(r for r in result["rows"] if r["source"]=="digne")["dat_identical"])
                    self.assertTrue(all(r["typed_identical"] for r in result["rows"] if r["source"]!="w1zardz"))
                    loss=next(r for r in result["rows"] if r["source"]=="w1zardz")
                    self.assertEqual((loss["ru_lost"],loss["unique_loss_pct"],loss["typed_identical"]),(1,33.3333,False))
                    # Compare the direct CLI with the explicit legacy batch configuration.
                    for file in seen.iterdir():
                        file.unlink()
                    config=dict(Filter=str(filter_bin),Delta=str(binary),Baseline=str(baseline),
                                Mode="locked",Workers=2,CompareSequential=True,Reuse=True,
                                Inputs={name:str(root/(name+".source")) for name in audit.DAT_NAMES+audit.TEXT_NAMES if name!="digne"},
                                V2fly=str(root/"v2fly-corporate-extra-domains.txt"),
                                **{field:str(files[key]) for field,key in (
                                    ("Manifest","CATEGORY_FILE"),("Hydra","HYDRA_APPEND_FILE"),
                                    ("Local","LOCAL_RU_INPUT_FILE"),("Block","LOCAL_BLOCK_INPUT_FILE"),
                                    ("Approved","RU_APPROVED_MANIFEST"))})
                    legacy=root/"legacy.json"
                    subprocess.run([binary,"attribution","batch",legacy],input=json.dumps(config),text=True,check=True)
                    self.assertEqual(report.read_bytes(),legacy.read_bytes())
                    self.assertEqual(result,evaluate(compare_sequential=True,reuse=False))
                    self.assertEqual(len(list(seen.iterdir())),1+2*len(audit.NAMES))
                    files["CATEGORY_FILE"].write_text(manifest+"digne|category-ru\n")
                    evaluate(compare_sequential=True)
                    self.assertEqual(len(list(seen.iterdir())),1+2*len(audit.NAMES))
                    files["CATEGORY_FILE"].write_text(manifest)
                    for mode,error in (("serial","differs from sequential"),
                                       ("control","does not reproduce baseline bytes"),
                                       ("build","ablation local"),
                                       ("changed","shared attribution inputs changed"),
                                       ("category","shared attribution inputs changed")):
                        with self.subTest(mode=mode),self.assertRaisesRegex(ValueError,error):
                            evaluate(mode,compare_sequential=mode=="serial")
                        (root/"runetfreedom.source").write_bytes(b"runetfreedom")
                    fake_delta=root/"gate-wrapper"
                    fake_delta.write_text('''#!/bin/sh
if [ "$1" = attribution ]; then exec "$REAL_DELTA" "$@"; fi
if [ "$FAKE_MODE" = disagreement ]; then
    echo "DELTA RU: release=3 candidate=3 newly_covered=99 lost=0"
    exit 0
fi
"$REAL_DELTA" "$@"
exit 1
''')
                    fake_delta.chmod(0o700)
                    with patch.dict(os.environ,{"REAL_DELTA":str(binary)}):
                        for mode,error in (("disagreement","independent coverage disagreement"),
                                           ("gate-fail","unexpected independent gate failure")):
                            with self.subTest(mode=mode),self.assertRaisesRegex(ValueError,error):
                                evaluate(mode,delta=fake_delta)
                    (tree/"data/category-ru").write_text("changed\n")
                    before=report.read_bytes()
                    with self.assertRaisesRegex(ValueError,"v2fly data archive fingerprint mismatch"):
                        evaluate(report=report)
                    self.assertEqual(report.read_bytes(),before)
                    with patch.dict(os.environ):
                        del os.environ["KYORESUAS_RU_STANDARD_INPUT_FILE"]
                        with self.assertRaisesRegex(ValueError,"missing source environment variable KYORESUAS_RU_STANDARD_INPUT_FILE"):
                            evaluate()
            finally:
                os.chdir(previous)

    def test_invalid_worker_counts_fail_before_build(self):
        import audit_source_attribution as audit
        for count in (0,5,True):
            with self.subTest(count=count),self.assertRaises(ValueError):
                audit.run(None,None,None,"locked",workers=count)

    def test_go_rows_match_legacy_oracle(self):
        from locked_geosite_inputs import locked_cli
        _, binary = locked_cli()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            baseline=root/"baseline.dat"
            candidate=root/"candidate.dat"
            old_ru=[(3,"a.example.com",b""),(3,"notexample.net",b""),(2,"example.net",b"")]
            others={name:site(name,[(3,"example.org",b"")]) for name in sorted(CATEGORIES-{"RU"})}
            old=site("RU",old_ru)+b"".join(others.values())
            baseline.write_bytes(old)
            cases={
                "identical":old,
                "reordered":b"".join(reversed(list(others.values())))+site("RU",old_ru[::-1]),
                "typed coverage":site("RU",[(3,"example.net",b""),(2,"example.com",b"")])+b"".join(others.values()),
                "label boundary":site("RU",[(2,"example.net",b""),(2,"com",b"")])+b"".join(others.values()),
                "protected type":old.replace(others["BLOCK"],site("BLOCK",[(2,"example.org",b"")])),
                "missing category":old.replace(others["YOUTUBE"],b""),
                "extra category":old+site("OTHER",[(3,"example.org",b"")]),
                "replaced category":old.replace(others["YOUTUBE"],site("OTHER",[(3,"example.org",b"")])),
                "raw host":site("RU",[(3,"A.Example.com",b"")])+b"".join(others.values()),
            }
            original=parse_dat(baseline)
            for name,raw in cases.items():
                with self.subTest(case=name):
                    candidate.write_bytes(raw)
                    categories=parse_dat(candidate)
                    lost=delta(original["RU"],categories["RU"])
                    added=delta(categories["RU"],original["RU"])
                    protected=set(categories)==set(original) and all(categories.get(c)==original[c] for c in original if c!="RU")
                    expected=dict(ru_rules=3,ru_lost=len(lost),ru_added=len(added),lost=lost,added=added,
                                  protected_identical=protected,typed_identical=categories==original,
                                  dat_identical=raw==old,sha256=hashlib.sha256(raw).hexdigest())
                    actual=subprocess.check_output([binary,"attribution","row",baseline,candidate],text=True,timeout=15)
                    self.assertEqual(json.loads(actual),expected)
            for raw in (old[:-1],old+others["BLOCK"],old.replace(others["BLOCK"],b""),old+site("OTHER",[(1,"bad",b"")])):
                candidate.write_bytes(raw)
                with self.assertRaises(ValueError):
                    parse_dat(candidate)
                self.assertNotEqual(subprocess.run([binary,"attribution","row",baseline,candidate],capture_output=True,timeout=15).returncode,0)
            baseline.write_bytes(old.replace(others["YOUTUBE"],b""))
            candidate.write_bytes(old)
            self.assertNotEqual(subprocess.run([binary,"attribution","row",baseline,candidate],capture_output=True,timeout=15).returncode,0)
