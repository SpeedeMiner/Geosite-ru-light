# Code and pipeline audit — phase 1, 2026-12-09

Status: initial evidence-backed architecture/performance audit, NOT a completed line-by-line review. Baseline [3aeef354](https://github.com/SpeedeMiner/Geosite-ru-light/commit/3aeef354ea9aae7c06753e77b4c286132fc1d096). No production code, workflow, rules, state, release or existing PR changes. No new production VPN, apply, benchmark or publish. All proposed savings are hypotheses unless explicitly recorded as measurements.

## Scope and evidence

Recursive Git tree returned untruncated; inventoried all tools/internal/tests/workflows. Main workflow 1085 lines. Reviewed the job/step structure and targeted source sections of fetch/locked inputs, source attribution, build/filter/delta, SRS/MRS, corporate discovery, VPN plan/budget/admission/uTLS, state persistence, promotion, publishing, bundle identity and delivery. Previous T01–T08: [architecture audit](../audit/stage-3-architecture.md#8-findings-and-priority-queue-technical-audit). Remaining full-source/test review, upstream pinned adapter/namespace, fault injection, profiling, and multi-run timing distributions are not complete. Do not interpret this report as security certification.

## Baseline (actual jobs, seconds)

[Production run 48030688359](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48030688359), 2026-12-08 09:33:52–09:39:45 UTC, 353 s from first job to last successful job. 14 jobs including skipped alert. 776 s sum of active job durations (not billed time). Build 68, corporate 42, review 11, publish 18, delivery 7, plan 7, VPN shards 118/150/134/176, collect 12, state 16, promotion no-op 17. Critical path: build → corporate → plan → slowest VPN shard → collect → state → promotion. Publish/delivery already parallel to research and finish sooner. Runner queue/schedule latency excluded; this is one run, not median/p95.

| VPN batch | setup step | measurement step | total |
|---|---:|---:|---:|
| 0 | 26 | 71 | 118 |
| 1 | 54 | 75 | 150 |
| 2 | 36 | 79 | 134 |
| 3 | 47 | 101 | 176 |

[Final PR71 CI 48149352867](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48149352867): build 85 s (locked attribution 20, isolated live attribution 22, tests/build tools 16, Go setup 9), corporate 59 s (report 38). 42 s attribution = 49.4% of build, even for Markdown-only change. Candidate DAT matched rolling, RU delta 0. Distinguish PR wall time, production wall time, runner-seconds and queue time.

## Findings / priority queue

| ID | Priority | Source | Evidence / change to evaluate |
|---|---|---|---|
| A01 | P1 | .github/workflows/blank.yml:3–6 | Single global concurrency group serializes PR and production. Default pending replacement even with cancel-in-progress:false; [GitHub docs](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency). Separate PR group per PR (cancel stale), production group with queue:max if validated, retain write serialization and ref checks. Potential lost pending cycle, no observed incident asserted. |
| A02 | P1 | blank.yml:650–725 | Four VPN shards each checkout 4 trees, apt, venv/pip, test adapter, compile two Go tools, verify and build inventory. 163 runner-seconds in preparation step alone. Prepare content-addressed verified kit once, start alongside build, verify SHA/ABI on each shard; system deps remain per runner or use pinned image after security assessment. |
| A03 | P2 | blank.yml:452–471; tools/audit_source_attribution.py:46–120 | Sequential omission builds on every PR. Keep exact locked result keyed by code/toolchain/input/manifest/local digests; live attribution on explicit research lane or actual source change. Preserve reporting semantics; not a provenance partition. |
| A04 | P2 | blank.yml:202–212, 383–410; tools/build_geosite_srs.py:143–155; tools/build_geosite_mrs.py:103–115 | Python, Go and uTLS tests sequential; formats sequential per category (18 categories x 2 subprocesses x 2 formats). Benchmark bounded parallel execution in same runner (2–4 workers), deterministic output ordering, unique temporary paths, fail closed and retain full round-trip/golden. No measured speedup yet. |
| A05 | P2 | tools/run_corporate_audit.sh:14–45; blank.yml:857–912 | Corporate recompiles geosite-delta; optional inventory fetched also in build. Share verified tool and evidence snapshots with strict same-run provenance; start independent input/CT work early, finish against validated candidate. Preserve complete evidence gate. |
| A06 | P1 design | tools/apply_auto_promotion.py:314–330,355–421,449–534 | Main then state then release, not atomic; existing refs/receipts fail closed but recovery needs human. Introduce immutable transaction ID and staged recovery, test atomic multi-ref push capability separately, retain CAS/lease and verify exact receipt-bound bundle. Never auto-rebuild different bytes for partial recovery. T02/T03. |
| A07 | P2 | tools/apply_auto_promotion.py:355–382; blank.yml:1018–1044 | Promotion apply re-clones pinned tree, materializes inputs, repeats all tests and compile/format checks. No-op still sets Go and downloads anchors (17 s total in sample). Reuse validated inputs/tools only if exact provenance and invariants match; plan first; full semantic, golden and round-trip for changed candidate mandatory. Benchmark apply separately. |
| A08 | P2 | tools/weekly_vpn_budget.py:125–187; tools/weekly_vpn_admission.py:23–40; tools/weekly_vpn_utls.py:62–145 | Source-text injection and monkeypatch of pinned adapter is brittle, despite fail-closed anchors. Replace with explicit versioned adapter interface after contract tests; audit external namespace and dependencies. Keep 2 distinct RU ASNs, strict TLS, pre/post canary and complete per-host evidence. |
| A09 | P2 | tools/weekly_vpn_plan.py:39–49,131–143; tools/ru-geosite-filter/weekly_review.go | Python parses Go source for held roots. Single typed policy data file or versioned machine-readable CLI; preserve golden equivalence, reject unknown schema. |
| A10 | P2 | tools/utls-probe/main.go:139–149,331–335; tools/utls-probe/dns.go:61–73 | Already concurrent 20 workers. Linear prefix matching and DNS negative confirmation deserve profiles before refactor. Evaluate prefix index and per-tunnel resolver reuse, never share DNS or observations across ASNs/cycles, never weaken NXDOMAIN. No evidence CPU is bottleneck. |
| A11 | P2 | tools/check_bundle_identity.py:21–35; tools/verify_geosite_distribution.py:55–86 | No-op still performs 81 byte checks (channels sequential in identity, parallel in delivery). Benchmark shared channel orchestration, retain all 43+38 validations, manifest, retries and independent numbered guard. Last delivery only 7 s, not top priority. |
| A12 | P2 | tools/fetch_geosite_sources.py:83–151; tools/locked_geosite_inputs.py:82–105 | Already concurrent 8/5; no blind concurrency increase. Evaluate verified content-addressed cache and conditional revalidation with strict freshness semantics, no LKG publication bypass. |
| A13 | P2 | blank.yml:600–655,742–777,951–1085 | Repeated complex mode predicates; historical branch allowlist asymmetry T05; alert excludes manual/publish-only T06. Central typed mode contract, least privilege and test matrix, explicit research label policy. Separate automatic incident reconciliation. |
| A14 | P2 | tools/ru-geosite-filter/build.go:372–861; tools/geosite-delta/release_policy.go | Large build routine; extract typed source parsing, normalization, coverage/projection and serialization into tested pure functions incrementally. Preserve byte equality and protected categories. Benchmark first. T04 IDN equivalence fixtures. |
| A15 | P2 | docs/project-passport.md, tools/verify_numbered_geosite_recovery.py | Existing registry gap v11.21 and external wrapper review limits; separate reviewed recovery registry/compatibility work, never infer verification from docs. |

No new reproduced P0 incident. Priority assignments describe potential impact and implementation order, not demonstrated production failures.

## Target architecture (proposal)

Read-only CI per PR → change classification → tests + locked inputs/tool artifacts → DAT/gate → SRS/MRS/golden → candidate receipt. Optional attribution/corporate research lanes. Never write production refs from PR.

Production single writer, queue protected: start input fetch, test/tool prep, pinned VPN kit concurrently; candidate build and strict gate; independent corporate prefetch then candidate-aware review; bounded VPN plan/shards → complete evidence → state. Validated formats and sealed bundle → publish → 81/81 delivery; current promotion waits for both lanes. Promotion plan → if no eligible, receipt/no-op; else validate changed candidate → transaction journal → CAS refs → exact sealed bundle publish → delivery → complete receipt. Recovery resumes only matching immutable receipt. No automatic promotion on incomplete evidence, stale state, failed delivery or policy conflict.

Automation extensions: per-stage machine-readable run metrics and daily summary; no-op fast paths with strict digest checks; bounded retries; explicit paused/blocked reason; automatic recovery only for proven idempotent operations; alert for failed/cancelled production modes and close after verified recovery; fair cohort scheduling; human review for ambiguous or broad suffix proposals. Keep existing two-day and archive rotation evidence policy/caps. No attempt to turn ambiguous decisions into unconditional automatic approvals.

## Proposed implementation order and acceptance

1. A01/A13 mode/queue safety, workflow contract tests for PR/push/schedule/ordinary/full manual/publish-only. Regression: PR cannot write or displace pending production; no write races.
2. A02/A05 verified kit, input/tool reuse; compare identical results against existing CI; tamper/ABI/cache-key tests.
3. A03/A04 parallel and cached read-only work; byte-identical locked DAT/SRS/MRS, golden assertions, strict protected categories; cache miss and corrupted cache tests.
4. A06/A07 transactional recovery and no-op plan; fault injection before/after every ref and publication operation, idempotent retry, stale state/receipt/rolling rejection, exact bundle recovery.
5. A08–A12/A14/A15 DNS/VPN, source and format quality, compatibility; benchmark and property/fuzz tests; no reducing evidence policy.

Baseline collection: at least 10 representative runs per frequently used mode (cold/warm cache separately), compare p50/p95, failures, runner-seconds, network bytes, VPN attempts/success, candidate and release digests. Actual promotion apply path separate from no-op. Initial engineering target (not guaranteed): daily 353 s → 240–300 s at similar network conditions; PR build 85 s → 45–60 s on valid attribution cache or docs-only path; maintain 180 Python tests and 222 golden assertions or expanded coverage, all format round-trips, 81/81 delivery. Avoid stacking overlapping hypothetical savings.

## Progress / next checkpoint

- Inventory + initial CI critical path: done.
- Source-level targeted findings: done as above, not exhaustive.
- Full per-file review with ledger, external pinned code review, history of failures and multi-run benchmarking: open.
- Implementation, regression testing, production validation: not started.
- Preserve main/state/release, do not merge audit or launch production runs without separate authorization.
