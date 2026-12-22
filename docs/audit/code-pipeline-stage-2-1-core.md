# Phase 2.1 — core builder, semantic gate and binary formats

Baseline 3aeef354ea9aae7c06753e77b4c286132fc1d096, Draft PR [72](https://github.com/SpeedeMiner/Geosite-ru-light/pull/72). Read-only technical inspection; findings are static unless otherwise identified. No production code, policy, state, release changes. No new VPN, promotion, publishing or local benchmark run. [Initial report](code-pipeline-optimization-2026-12-09.md).

## Review ledger

Full production-source text reviewed at baseline: tools/ru-geosite-filter/{build,common,validate,main}.go; tools/geosite-delta/{main,release_policy,project_release,promotion}.go; internal/ruretired/{icq,parked}.go; internal/ruunregistered/{domains,full_losses}.go; tools/build_ru_category_manifest.py; tools/build_geosite_dat.sh; tools/build_geosite_{srs,mrs}.{py,sh}; tools/routing_assertions.py. Workflow semantic-gate section 231–337 rechecked. Related test inventory inspected via function/test-case excerpts (not exhaustive test-body review): tools/ru-geosite-filter/policy_test.go, tools/geosite-delta/{main,release_policy,project_release,promotion}_test.go, tools/test_build_geosite_{srs,mrs}.py, tools/test_routing_assertions.py. Existing tests/CI are evidence, not a new test execution. Remaining Go discovery, other tests, source locks, Python state/promotion and VPN, publisher/recovery, external adapter, and workflows remain for later subphases.

## Findings (B-series extends A-series)

| ID | Priority | Evidence and scope | Proposed improvement / acceptance |
|---|---|---|---|
| B01 | P2 | [build.go:63–72](https://github.com/SpeedeMiner/Geosite-ru-light/blob/3aeef354ea9aae7c06753e77b4c286132fc1d096/tools/ru-geosite-filter/build.go#L63-L72): each call creates concatenated exclusion slices; Names/ExcludedNames return copies. Called during ingestion and validation. | Build immutable exclusion index once per context; support both descendant-of-forbidden and suffix-covers-forbidden queries via apex and ancestor sets. Preserve exact Full vs suffix semantics and U-label aliases. Benchmark allocations and time, byte-equal output. |
| B02 | P2 | build.go:184–205,253–269; main.go:18–30. Mutable global exact policy/index/suppression state; single CLI execution safe by design but impedes reusable concurrent builds and ablation. | Explicit BuildContext and deterministic per-run stats. Reentrancy/race tests; no shared mutable map, same output and reports. |
| B03 | P2 | build.go:372–860, 17 positional args at 18–39. | Extract source decoding, typed policy, RU merge, Hydra, validation and serialization into pure/testable units. Keep CLI wrapper backward compatible. Independent parsing may be parallelized only with measured memory budget. |
| B04 | P2 | common.go:22–24,164–186,343–387 vs geosite-delta/main.go:29–40 vs manifest generator (Python IDNA). Different trim/trailing-dot and Unicode handling; builder checks byte lengths before ACE conversion. Known explicit aliases handled; arbitrary IDN equivalence not established. | Define normalization modes (input normalization vs canonical output validation); ACE/Unicode/IDNA policy, DNS length and underscore handling explicitly tested. First compare inventory and semantic delta; no silent conversion or coverage changes. |
| B05 | P2 quality | common.go:442–463 discards input rule type for RU; build.go:272–286 selects Full from approved manifest, otherwise root. Source Full→Root conversion is intentional and independently gated. | Preserve source type/provenance in diagnostics; strict local typed-rule/approval mismatch lint. Do not change third-party positive-source semantics without policy review. Test unapproved Full, parent expansion, known exact protection. |
| B06 | P2 quality | geosite-delta/main.go:18–45 deduplicates typed rules in maps, ignores attributes, trims opaque value despite comment about exact encoding. Python parse_dat rejects duplicate fields/rules and attributes; normal CI runs separate validator and formats. | Separate tolerant historical/source decoder from strict candidate decoder. Reject malformed candidate, attributes, duplicate/empty rules; document exact opaque representation for baseline. Fixtures demonstrate guard boundaries. No demonstrated production bypass. |
| B07 | P2 | project_release.go:82–132 reads and unmarshals both DATs twice (decode + read closure); normalization differs between indexed decode and raw projectRU. | Read once, typed immutable view plus protobuf reference; reject noncanonical candidate and retain historical baseline behavior. Eliminate duplicate decode, benchmark memory/time, exact output SHA and projection fixtures. |
| B08 | P2 | project_release.go:33–58 admission loops all reviews for every live/rolling rule. | Pre-index exact hold/reject names and their ancestors for suffix checks; compare old/new algorithms on generated test inputs, particularly shared CDN descendants and exact vs root behavior. |
| B09 | P3 | build.go:312–315,532–534; local block dedup twice 585–596 after common.go:465–483. Policy-denied rules conflated with duplicates. | Typed result enum and deterministic stats; separately report duplicate, excluded, suppressed exact ancestor, held, invalid, compacted. Do not change routing. |
| B10 | P2 | build_geosite_srs.py:88–99,143–155; build_geosite_mrs.py:59–81,103–115. Per-category compile/decompile sequential and shared source/decoded names. 18*2*2 = 72 compiler invocations. | Parallel independent categories with distinct work directories; bounded workers, timeout per subprocess, aggregate sorted checksums only after all succeed. Failure/cancel and late failure tests. Retain golden and typed round-trip. Never parallelize current loop unchanged (file collisions). |
| B11 | P2 | build_geosite_srs.sh:7–16; build_geosite_mrs.sh:7–22. Pinned compiler archives verified; MRS supports offline archive, SRS only downloads. | Symmetric offline support for pinned SRS archive; verified cache by SHA/platform/version, never trust cache alone. Compiler download can run parallel to DAT. Test wrong hash/truncated archive, exact output. |
| B12 | P2 | build_ru_category_manifest.py uses errors=ignore for both reads, traverses include graph separately twice and executes at import with mutable global state; direct v2fly importer canonicalizes IDNA unlike Go. | Pure manifest builder and single parsed graph with distinct traversal policies; strict UTF-8 with explicit failure, report rejected inputs, keep selective includes and negative category exclusions. Unit fixtures for cycles, selective includes, missing required nodes, bad UTF-8 and IDN. |
| B13 | P2 | routing_assertions.py: load restricts fixture to 50–100 unique hosts, checks RU only; actual 74*3 existing golden checks. | Versioned fixture schema with per-category positive/negative exact and suffix cases, IDN and overlap tests; preserve existing 74 and expand deliberately. Current typed protected-category gate remains mandatory. |
| B14 | P3 | common.go:196–215; geosite-delta/main.go:47–63. Ancestor lookup already label-bounded O(labels), not quadratic. | Keep existing algorithm, benchmark before trie replacement. Avoid normalization inside sort comparator after canonicalization guarantee; preserve deterministic order. |
| B15 | P2 | geosite-delta/release_policy.go:196–252,257–318 and workflow 231–337. Live projection separately validated; rolling plus pinned floor, explicit review, blocked drift not publishing. | Preserve independent gate. Use structured machine-readable result (typed status, delta, reason, SHA) instead of relying only on CLI exit/Markdown parsing. Add differential tests for hard errors vs review-only statuses and contaminated baseline. |

No reproduced P0/P1 incident in this core subphase. Prior P1 design findings in initial report remain. B-series priorities are engineering judgement, not severity certification.

## Correctness invariants

- Full rules never silently widen, except explicitly established upstream import policy and approved coverage; local exact approvals remain protected.
- Preserve 18 compact roots (17 TLD and sber), all 18 categories, protected BLOCK/Hydra and exact Crashlytics rule. Keep ICQ, parking, registration, 4pda.to and habr.com subtree decisions. No accidental global com/net/org suffixes.
- Maintain deterministic DAT SHA for behavior-preserving changes; canonical order of SRS/MRS checksums; compare typed sets and actual client behavior when feasible.
- Strict candidate validation independent of projection; historical floor remains independent of rolling checksum; no weakening gates to gain speed.
- Existing policy tests, 180 Python tests and 222 golden checks from baseline CI are regression minimum, not a cap. Additional fuzz/property cases, race tests, malformed protobuf fixtures and differential projection tests proposed.

## Priority implementation candidates after full audit

1. B01/B08 indexes with equivalence fixtures and Go benchmarks (low-risk behavior-preserving); B02 context extraction as prerequisite to concurrent ablations.
2. B10/B11 format parallelism and verified offline tool reuse (isolated PR). Test 1/2/4 workers; compare wall time/RSS, no additional broad network permissions.
3. B06/B15 decoder/gate contract hardening with historical fixtures. Separate policy-neutral refactor from semantic changes.
4. B04/B05/B12/B13 normalization and policy diagnostics (separate PR, no auto-approval of changed routing).
5. B03/B07/B09/B14 refactor and measure as needed.

No performance gain measured for B-series. Prior single-run CI data cannot establish these changes as speedups. Use pinned baseline and identical input hashes; compare cold/warm medians/p95, allocations/RSS, and output digest.

## Next checkpoint

Phase 2.1 complete for the listed production files, not the entire repository or all related tests. Next subphase: source ingestion/lock/cache, attribution and corporate research (review all relevant source and test bodies), followed by VPN/admission/state and transactional promotion/publication. Keep ledger and findings in PR72; implementation separate. Do not merge or run production solely for audit.
