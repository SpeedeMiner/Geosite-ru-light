# R0.1 — residual source audit and isolated defect reproduction

Baseline 3aeef354ea9aae7c06753e77b4c286132fc1d096; [Draft PR72](https://github.com/SpeedeMiner/Geosite-ru-light/pull/72). Read-only production audit. No changes to main, state, release, rules, dependencies or other repos. No GitHub Actions dispatch, live VPN, parking scan, publication or registration requests. Local temporary fixture only.

## Inventory and additional review ledger

Recursive tree at baseline untruncated: 110 Go/Python/Bash/YAML files, all under tools/, internal/, tests/ or .github/; 50 test files named test_*.py or *_test.go. These counts are not a coverage percentage or count of test cases. Prior eight reports document reviewed component sources and test bodies/inventories. This phase read remaining local auxiliary production files: tools/audit_domain_parking.py (504 lines including terminal section), audit_parking_followup.py, verify_service_tls.py (149), ru-geosite-filter/weekly_review.go (80). Full test text reviewed: test_audit_domain_parking.py, test_verify_service_tls.py, test_weekly_release_gate.py, test_persist_domain_verification.py, test_complete_negative_vpn_evidence.py, test_daily_cycle.py, geosite-delta/replay515_test.go; rechecked test_verify_numbered_geosite_recovery.py and test_promotion_workflow.py. No repository test suite executed.

Pinned dependency inspection (read only):
- Geosite-ru-light c84fc559733525194da3f899cc5b10bc8a1bdebf, docs/research/2026-11-14-wide-post-v11-18/get-audit/vpnobratno_get.py: all source ranges 1–702 read. Historical curl research code and special case catalogues are not necessarily executed by current uTLS wrapper; do not conflate.
- Geoip-ru-server 30e797f05ddb8e38ccc2c44938b64846b4fce2fb, .github/reachability/inventory/main.go and main_test.go: full text read. Namespace shell fully reviewed in phase 2.4. vpn_gate.py and runner.py, historical adapter imported modules and full external test suite still require deeper review of reachable paths. No Geoip-ru-server modification.

## Reproductions

### G01: missing internal packages in offline replay

Exact source tools/verify_numbered_geosite_recovery.py:54–71 copies only data/local/tools and go.mod/go.sum, then builds ./tools/ru-geosite-filter with -mod=readonly and GOPROXY=off, GOSUMDB=off, GOTOOLCHAIN=local, GOWORK=off. Actual filter build.go:11–12 imports github.com/SpeedeMiner/Geosite-ru-light/internal/{ruretired,ruunregistered}. Actual test_verify_numbered_geosite_recovery.py:30–34 mocks replay.

Executed local isolated minimum Go module with both exact import paths and stub packages. Reproduced copy and go build operations (not original DAT materialization or actual production module/dependencies). Results:

    baseline exit=1 internal exists=False binary exists=False
    tools/ru-geosite-filter/main.go:3:2: cannot find module providing package github.com/SpeedeMiner/Geosite-ru-light/internal/ruretired: import lookup disabled by -mod=readonly
    tools/ru-geosite-filter/main.go:4:2: cannot find module providing package github.com/SpeedeMiner/Geosite-ru-light/internal/ruunregistered: import lookup disabled by -mod=readonly
    proposed exit=0 internal exists=True binary exists=True

Reproduction recipe (standalone; no network, no repo changes):
```python
from pathlib import Path
from tempfile import TemporaryDirectory
import os, shutil, subprocess

with TemporaryDirectory() as tmp:
    base = Path(tmp)
    root = base / "source"
    snapshot = base / "snapshot"
    for part in ("data", "local", "tools/ru-geosite-filter",
                 "internal/ruretired", "internal/ruunregistered"):
        (root / part).mkdir(parents=True)
    (snapshot / "domain-list-community").mkdir(parents=True)
    module = "github.com/SpeedeMiner/Geosite-ru-light"
    (root / "go.mod").write_text(f"module {module}\n\ngo 1.20\n")
    (root / "go.sum").touch()
    for name in ("ruretired", "ruunregistered"):
        (root / "internal" / name / "fixture.go").write_text(f"package {name}\n")
    (root / "tools/ru-geosite-filter/main.go").write_text(
        'package main\nimport (\n'
        f' _ "{module}/internal/ruretired"\n'
        f' _ "{module}/internal/ruunregistered"\n'
        ')\nfunc main() {}\n')
    env = dict(os.environ, GOPROXY="off", GOSUMDB="off",
               GOTOOLCHAIN="local", GOWORK="off")
    for name, parts, expected in (
        ("baseline", ("data", "local", "tools"), False),
        ("proposed", ("data", "local", "tools", "internal"), True),
    ):
        work = base / name
        work.mkdir()
        for part in parts:
            shutil.copytree(root / part, work / part,
                            ignore=shutil.ignore_patterns("__pycache__"))
        for item in ("go.mod", "go.sum"):
            shutil.copyfile(root / item, work / item)
        shutil.copytree(snapshot / "domain-list-community",
                        work / "domain-list-community")
        result = subprocess.run(
            ["go", "build", "-mod=readonly", "-o", "./recovery-filter",
             "./tools/ru-geosite-filter"],
            cwd=work, env=env, capture_output=True, text=True, timeout=40)
        print(name, result.returncode, result.stderr)
        assert (result.returncode == 0) == expected
```

Confirmed mechanism, not full real offline DAT replay. R2: add actual replay source-layout regression test that calls production replay with controlled stubs for external operations, include internal immediately; then integration replay from exact full tracked source tree, pinned verified module cache and input archive, compare five core files and current full bundle. Never publish from fixture.

### H01: path coverage

Read baseline blank.yml and domain-parking-audit.yml through GitHub API; programmatically extract on.pull_request/on.push paths and evaluate exact names and prefix/** globs (all relevant patterns). Observed:

| Single changed path | blank PR | blank main push | parking PR |
|---|---|---|---|
| internal/ruunregistered/domains.go | false | false | false |
| internal/ruretired/icq.go | false | false | true |
| tools/ru-geosite-filter/build.go | true | true | false |
| data/v11-approved-effective-ru.txt | true | true | false |
| docs/audit/example.md | true | false | false |
| README.md | false | false | false |

No actual GitHub event created; configuration defect confirmed. R1: include internal/** both events and permanent trigger contract regression for all active source roots; use proper YAML parser/actionlint. README handling explicit decision rather than unintentional bypass.

### H04: research mode drift

Read actual workflow predicates and extract job if expressions (exact job section / step id). For same-repo PR branch fix/daily-approved-publication, no vpn-live-test label, otherwise healthy dependencies and targets:
- base plan L351 and weekly-vpn-plan L602 contain exact branch condition.
- weekly-vpn-measure L653 and weekly-vpn-collect L744 omit it; neither other exact branch nor automation/weekly-vpn- prefix matches.
- All four share same-repo guard and explicit vpn-live-test label alternative.

Static predicate inconsistency confirmed; no GitHub run started. Existing test_promotion_workflow.py:27 fixes github.head_ref to unrelated branch. R1: parameterize branch/mode fixture, evaluate complete truth table (including fork, label, schedule, ordinary/full manual, push and cancellation), verify all research lane predicates agree except intentional writes. Keep production-only quarantine. Do not restore obsolete branch exceptions without determining whether they should be retired.

## Residual observations I01–I07 (not all defects)

| ID | Priority | Evidence and next action |
|---|---|---|
| I01 | P2 | audit_domain_parking.py:98–114,221–265,400–453: 3 sequential dig invocations per hostname/redirect, 48 default workers, pool.map ordered output, no explicit total scan wall budget/checkpoint beyond workflow 120min. Existing HTTPS-only public pinned destinations, no automatic removal. Add bounded staged DNS inventory and resumable immutable scan plan, timeout classes, progress independent of slow early host, verify complete accounting. Do not expand scanning or loosen TLS/redirect boundary. |
| I02 | P2 | audit_domain_parking.py:343–369 reads each locked DAT twice (SHA and parse), ~87MB dominant source; alias search also processes unrelated categories. Read/hash once or streaming verified input, preserve full source/category inventory and exact selected flag. Benchmark before changing. |
| I03 | P2 | audit_parking_followup.py:14–48 fixed nine historical names, 3 host variants x 6 DNS kinds, registry serial after seven-worker web/DNS pool; hardcoded expiry criteria for two historical IDNs, broad exception handler and no explicit complete receipt. Separate historical replay fixtures from explicitly authorized current review, share registry snapshot, typed result and independent evidence. No automatic expiry/removal. |
| I04 | P2 | verify_service_tls.py:23–38,67–120: diagnostic requires pinned RU root/intermediate and observed leaf optionally, public CA supplied by caller and digest computed after verification. Good isolated trust checks and tests. Stage bounded exact CA bundle before verify, bind observed timestamp and fingerprint for reproducible evidence, distinguish supplemented vs presented chain; no weakening hostname/chain verification. Not used as automatic authorization. |
| I05 | P2 | pinned inventory/main.go:113–119 checks every RU prefix against every PRIVATE prefix; valid canonical/duplicate/category guards, sorted TSV. Benchmark actual sizes before any index change; share already verified inventory kit E01 rather than changing upstream. Tests cover counts and canonical CIDR only; propose isolated fixtures for overlap/category/duplicate; no external changes. |
| I06 | P2 | historical vpnobratno_get.py:201–205 verifies exact three upstream file digests, :226–242 checks namespace, :512–607 dynamic global monkeypatch and admission set, :614–640 old finish_code counts URLs via sets and requires HTTP responses; current local weekly wrapper replaces this with stricter modern completeness and independent classifier. Maintain explicit adapter API and regression tests (E09/E13), review reachable imported modules/runner/gate before reuse. Historical special URL/curl paths are diagnostics and not equivalent to current uTLS; do not optimize them as production bottleneck without actual call trace. |
| I07 | P2 | replay515_test.go:18–24 skips unless historical artifact supplied; pinned rolling hash and expected output SHA good; original research input digest not independently pinned in test. H12: preserve minimal reviewed immutable fixture and bind all input hashes, ensure mandatory offline replay check does not silently skip on missing fixture. No raw upstream redistribution without review. |

## Remaining R0 checklist

- Close remaining local test-body ledger (particularly full auto-promotion, state and VPN classifier/admission/budget/collector fixtures and Go policy/comparator tests). The 50-file inventory is not proof all bodies reviewed.
- Deep review reachable pinned upstream vpn_gate.py, runner.py, historical adapter imports/test_vpnobratno_get.py and relevant upstream test cases, avoid unrequested edits to Geoip-ru-server. Full namespace and inventory source already read.
- Execute focused source-layout regression and full offline replay with exact inputs and deps on a properly provisioned isolated test runner; no production publication. G01 minimal repro already confirmed.
- Build permanent H01/H04 configuration tests in R1, validate GitHub Actions actual syntax/default job status semantics with actionlint and fixtures. No live VPN required.
- Resolve full baseline ledger and test results before calling audit exhaustive. R1/R2 can be scoped independently once authorized; no merge of audit PR until review. 120 original observations plus seven residual I-series notes, overlaps remain. No measured speedup and no production outage caused by G01/H01/H04 demonstrated in this phase.
