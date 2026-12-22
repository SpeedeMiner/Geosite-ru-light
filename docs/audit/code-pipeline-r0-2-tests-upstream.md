# R0.2 — test contracts and pinned upstream VPN review

Baseline 3aeef354ea9aae7c06753e77b4c286132fc1d096; [Draft PR72](https://github.com/SpeedeMiner/Geosite-ru-light/pull/72). Read-only production audit. No production modifications, network probes, workflow dispatch, publication, or changes to Geoip-ru-server. Two isolated local Python function-level reproductions with synthetic inputs and no network.

## Reviewed material and coverage

Full local test bodies newly read: tools/test_auto_promotion.py, test_domain_verification_state.py, test_weekly_vpn.py, test_weekly_vpn_admission.py, test_weekly_vpn_budget.py, test_weekly_vpn_canary.py, test_weekly_vpn_classify.py. Rechecked weekly_vpn_admission.py. Previous R0.1 and A–H reports enumerate earlier reviews. Full suite not rerun; this is source review, not passed tests.

Pinned upstream Geoip-ru-server 30e797f05ddb8e38ccc2c44938b64846b4fce2fb:
- vpn_gate.py (2870 lines): function inventory, selected complete function bodies/sections 624–843 (profile parsing/rebuild, ASN and metadata), 1475–1502 (deadline), 1877–2038 (consensus, firewall, resolver, tunnel readiness), 2336–2822 (run, teardown and report). Inspected call sites for nested deadlines.
- runner.py (1307 lines): function inventory and 82–180 complete read_inventory, map_address, load_targets.
- test_vpn_gate.py (2657 lines): relevant test inventory and full 151–249 range. Other upstream test bodies and full discovery/fetch worker implementation not completely reviewed.
- Historical adapter full body and upstream inventory/namespace were reviewed earlier in R0.1/E-series. No claim of complete external code audit.

## Existing test strengths

- Auto-promotion test_real_git_transaction_and_dry_run uses a real temporary bare Git remote, verifies dry-run no writes, main then state, receipt reconciliation, same-day no-op and partial main->state refusal. Actual build, sealing, publication are mocked, so not proof of recoverability or production build equivalence.
- PromotionValidationEnvironmentTest reproduces historical leaked production env causing three format fixture failures and verifies isolated test environment. Preserve this when refactoring orchestration.
- State tests cover positive/negative streaks, duplicate cycles, degraded verdict preservation, contradictions, parking manual-only, registry combinations and bounded/deferred work. Many fixtures are legacy weekly schema; keep compatibility but extend current daily and terminal recovery scenarios.
- Admission tests compile actual injected hook in synthetic upstream-shaped code, verify pre/post controls and replacement of degraded exits. Budget test reproduces failure 47759479739 with simulated outcomes, tests caps and duplicate-ASN skips; no new live measurement.
- Classifier fixtures protect parking, WAF, downgrade, false empty positives, verified Russian CA and captured truncated HTML shape. Keep conservative outcomes.
- Upstream rebuilds profile from constrained directives rather than executing arbitrary profile directives; namespace/firewall guards and cleanup, two-source egress IP/country checks, RIPEstat corroboration. Runner already uses bounded longest-prefix lookup over sets; do not replace it without measurements.

## J01 — inconsistent ASN observations discarded (P2 evidence quality, prioritize with E09/F03)

vpn_gate.py:1877–1912 compares IP and country from two metadata observations, then picks first nonzero ASN, discarding alternatives. At 2557–2573 RIPEstat compares only that selected value, sets asn_conflict; local weekly_vpn_admission.py:69–75 requires no conflict, >=2 metadata sources, positive ASN, global IPv4. verified_by_sources represents IP/country agreement, not necessarily agreement of ASN. No actual incorrect egress observed.

Executed isolated transcription of consensus branch with synthetic _parse_ip_metadata:
- Source A: same fixture IP and RU, ASN 12389.
- Source B: same fixture IP and RU, ASN 12714.
- Result: selected=12389, verified_by_sources=2; no error and second ASN is not retained.
Fixture output: SYNTHETIC ASN disagreement: selected= 12389 sources= 2 second reported ASN=12714.
This is a synthetic function-level check, not import/execution of the entire upstream module and not a real IP-country assertion.

Suggested contract: retain each observation's source/IP/country/ASN and RIPE origin set, explicitly label absent/disagreeing ASN vs IP/country consensus, treat contradictory credible evidence as inconclusive for promotion admission; version proof and re-evaluate compatibility. Do not require all providers to have ASN if policy allows independent corroboration; define minimum verified ASN basis explicitly. No change to upstream without separate authority.

## J02 — nested SIGALRM can extend outer deadline (P2 timing correctness)

vpn_gate.py:1475–1500 saves previous timer, installs inner timeout and restores previous remaining delay only on exit. Inner timeout may be longer than outer remaining. Relevant nested calls: fetch_bytes:514/526 called inside IP metadata and network info deadlines at 2544/2557; inspect actual call graph/exception paths before implementation.

Executed isolated copy of deadline logic with outer 0.05s, inner 0.4s, inner callback sleeping 0.16s, outer then sleeps 0.03s. Observed: elapsed=0.161s, outer limit=0.05s, inner completed=True, TimeoutError from outer after inner completed. No external operations. Confirms mechanism, not observed production budget overrun.
Propose absolute monotonic deadlines passed through call chain or min(existing remaining, requested), preserving previous handler/timer and reporting limiting phase. Regression test nested shorter/longer deadlines, restoration after error, signal constraints, no retries after outer expiration. Do not parallelize signal-based operations in threads without redesign. External changes only after authorization; a local contract may be sufficient.

## Other residual findings (proposals, not reproduced defects)

J03 P2: runner.py:82–117 contains RU x PRIVATE overlap validation; map_address:119–146 already indexed via sets. Benchmark overlap validation only if meaningful, share verified inventory kit (I05/E01).
J04 P2: vpn_gate.py:2004–2038 reads entire log then tails it repeatedly during tunnel wait; bounded tail/structured elapsed metrics may reduce unnecessary work. Do not change route guard or fatal marker semantics. Unmeasured.
J05 P2: current test_real_git_transaction_and_dry_run verifies local main/state ordering and partial detection but not actual resume, remote delivery or partial upload. Add isolated failure injection around every journal/commit/publish boundary, including main changed, state changed, absent DAT, ambiguous prior receipt. F11/G02–05.
J06 P2: distinguish legacy test fixture from modern proof (test_weekly_vpn.py legacy fixture uses identical exit IP for two ASNs; current modern admission requires distinct IP). Maintain explicit historical compatibility reader, modern exact two-ASN/IP uniform shard, attempt, canary and provenance tests.
J07 P2: expand registration fixture same-day rerun and saved proof identity, full modern nested receipt validation, terminal lifecycle and budget exhausted/registry failure. Preserve 20h/27d and 9-day policy; never convert UNKNOWN to UNREGISTERED. F03–09.

## Decision and remaining scope

R1 and R2 are ready for scoped implementation on separate branches, based on independent R0.1 reproductions. They do not depend on changing VPN transport. Start R1 with path coverage + consistent read-only research predicates and regression matrix; separate concurrency/queue changes for review. R2 include internal/ and real production replay source-layout test, then exact offline integration replay in properly provisioned environment. No merge, publish, or production state mutation until review/authorization.

R0 is not an exhaustive certification. Remaining full test-body coverage of Go policy/comparators and format/other selected tests, pinned upstream worker/discovery and external test coverage, actual full offline replay and full CI remain open. Do not unnecessarily block narrowly scoped R1/R2 fixes on unrelated external review. Complete upstream reachable-path review before VPN refactor (R6). Record each subsequent validation in its own PR. No measured performance gain. 127 A–I observations plus seven J notes (134, overlapping).
