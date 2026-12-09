# Phase 2.7 — CI architecture and implementation roadmap

Baseline 3aeef354ea9aae7c06753e77b4c286132fc1d096; [Draft PR72](https://github.com/SpeedeMiner/Geosite-ru-light/pull/72). Static audit and historical CI evidence, no production writes, new tests, live probes, dispatch or merge.

## Ledger and limits

All three workflow files inspected: .github/workflows/blank.yml (1085 lines, all job conditions/steps and source/publish/research/alert sections across this and prior phases), domain-parking-audit.yml (83), launch-weekly-rehearsal-2026-12-05.yml (21). Full tools/publish_weekly_review.py (275) and test_promotion_workflow.py (97), test_full_weekly_run.py (43), test_publish_weekly_review.py (195) read. Previous stages cover component source and most related test inventories. No claim of exhaustive full test-body review, parking scanner implementation, pinned external VPN adapter/inventory source or security certification. Audit remains open until remaining source/test ledger and isolated reproductions complete. No new test/benchmark executed.

## Schedule reliability and real critical path

API last five schedule runs at 2026-12-09 ~05:26 UTC:
| Run | Created UTC | Elapsed created->updated | Conclusion |
|---|---|---:|---|
| 48030688359 | Dec 8 09:33:49 | 357s | success |
| 47759479739 | Dec 7 05:52:18 | 337s | failure |
| 47613310280 | Dec 6 05:29:24 | 279s | success |
| 46369474615 | Nov 30 06:52:24 | 50s | failure |
| 45123725204 | Nov 23 06:23:02 | 57s | success |

Links https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/<id>. November uses older pipeline and is not a comparable baseline. Dec 8 first-job to last-job 353s (earlier report), API created->updated 357s. Three comparable daily runs only, one failure; no p95 claim. Dec 7 measure job 146431156796 failed after 184s: "verified 1 of 2 requested RU VPN exits; target_scan_status=COMPLETE"; collector 146432314657 failed, quarantine and promotion skipped, alert succeeded. Dec 6 measure 111–123s, build 45s, corporate 37s, collect 8s, quarantine 18s, promotion 21s. Dec 7 build 60s, corporate 46s, other shards 125–153s. Nov 30 failed semantic gate (step conclusion, not independently determined root cause).

Cron 0 0 * * * (05:00 UTC+5). Dec 6/7/8 creation offsets +5h29/+5h52/+9h33 UTC; no Dec 9 run visible at snapshot, not yet proof of missed cycle. GitHub documents delay and dropped jobs at peak times, recommends off-hour minute: https://docs.github.com/en/actions/how-tos/troubleshoot-workflows . Queue documentation: https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency . Do not attribute these actual delays solely to concurrency. Propose 00:17 UTC (05:17 local) with independent watchdog and duplicate-cycle safeguards, not a guarantee of timely execution.

## Current mode contract (as implemented, not recommendations)

| Mode | Inputs | Build | Corporate/VPN | State | Review | Publish | Promotion |
|---|---|---|---|---|---|---|---|
| ordinary PR | locked | yes incl locked/live attribution | corporate yes, VPN no | no | no | no | no |
| same-repo research PR (approved legacy branch/label) | locked | yes | corporate + conditional VPN | no | no | no | no |
| main push | locked | yes | no | no | no | gated rolling + numbered guard | no |
| schedule | live/projected | yes | yes | complete evidence only | if pending | gated rolling-only | configured mode, complete evidence + delivery/no-op conditions |
| main full manual | live/projected | yes | yes | yes, complete evidence | if pending | rolling-only, DAT must equal published baseline | forced dry-run |
| ordinary main manual | locked | yes | no | no | no | gated rolling + numbered guard | configured mode, existing current evidence |
| main promotion_publish_only | locked | yes | no | no | no | normal gate, NOT explicitly rolling-only | no |
| incompatible manual flags | rejected | fails before materialization | no | no | no | no | no |
| manual on non-main | no effective build | skipped | no | no | no | no | no |

Dry-run of promotion is not global read-only rehearsal: state, review, and permitted rolling publication still can write in full manual mode. Do not describe it as an entirely nonmutating dry-run. PR mode no production writes; all actions pinned SHA, most jobs explicitly permissions; checkout persist-credentials:false. Preserve least privilege and pinned provenance.

## H01–H15

| ID | Priority | Evidence and remediation |
|---|---|---|
| H01 | P1 | blank.yml:23–46 omits internal/** in both PR and push paths despite production Go imports; domain-parking-audit only covers internal/ruretired/**. Internal-only changes can bypass main CI/publication trigger. Include internal/** and complete code/policy dependency inventory, README/doc-only classification explicitly. Tests for internal/ruunregistered, internal/ruretired, nested module, workflow, rule changes. |
| H02 | P1 design | blank.yml:3–6 single concurrency group for PR and production, default pending eviction. Separate per-PR read-only groups (cancel obsolete PR), single serialized production writer group with queue:max after validation, no cancellation of in-flight writes. Include all mutating workflows in same contract. Verify stale queue entries and refs, not simply run everything simultaneously. A01. |
| H03 | P1 reliability | blank.yml:33–35 cron at top of hour; actual offsets above. Off-hour cron, independent missed-cycle detector with explicit expected UTC cycle and bounded recovery dispatch, no duplicated state credit or stale-main writes; distinguish not-created, queued, failed, skipped, complete. Scheduler and queue delay are separate metrics. |
| H04 | P2 | blank.yml:351,602 vs 653,744: fix/daily-approved-publication listed in base plan/plan but absent in measure/collect. Existing test_promotion_workflow fixes github.head_ref to unrelated branch and doesn't enumerate allowlist; use explicit mode contract and matrix every historical branch, fork, label. Retire historical branches after tests. |
| H05 | P1 design | blank.yml:954 permits publish/post-publish both skipped without distinguishing verified identity, review pending, blocked source freshness. apply script has independent gate, so no bad production result asserted. Replace implicit skipped success with explicit release disposition and verified anchor receipt; preserve intentionally approved promotion from trusted locked state during live drift only by deliberate policy. |
| H06 | P1 design | blank.yml:729,756–765,777; Dec 7 actual partial batch failure. Keep complete two-ASN requirement and fail-closed state; retry only failed batch with exact plan, source SHA, cycle, attempt and per-shard proof; validated compatible complete set required, no stale/mixed evidence. Rerun behavior of v4 artifact names not proved; use unique names/digest manifests and test job rerun semantics. E09/E15. |
| H07 | P2 | blank.yml:337–340,623–624,903–915. Required corporate evidence upload/download tolerates failure. Producer file check does not ensure delivery. Explicit COMPLETE/PARTIAL/UNAVAILABLE and hash-bound artifact contract; required missing evidence blocks corporate eligibility, preserve independently proven archive lane only if policy explicitly permits. D09. |
| H08 | P2 | blank.yml:349–380,383–571,859–860: corporate waits entire build though validated candidate uploaded earlier; workflow job dependency waits completion. Move independent prep before candidate; split validated DAT producer, formats/seal and corporate research lanes, remove duplicate checkout/build only with measured runner overhead. Current publication already parallel with research. A02/A05/E01. |
| H09 | P2 | blank.yml:452–471 locked/live attribution on all PR including docs, corporate on every PR; event labeled triggers full build for any label. Change-aware entrypoint, independent opt-in live research, verified locked receipt. Required stable CI result even for docs-only/no-op; no skip of semantic gate for actual rule/code changes. C01/C02. |
| H10 | P2 | blank.yml:1053–1085 alerts schedule/full manual failures/cancellation only; no push/ordinary manual/publish-only, no missed schedule or skipped-required detection or success resolution. Independent read-only health monitor + narrowly scoped issue writer, dedup by cycle/transaction and verified recovery, never auto-close unrelated issue. Test actual failure, cancellation, missing cycle and delivery failure. |
| H11 | P2 | blank.yml:777,828,1031–1044 full manual forces only promotion dry-run. Explicit mode names and capability flags; preserve existing full manual semantics for compatibility or document migration; introduce truly read-only rehearsal (no state/review/release writes), separate explicit recovery from normal publish. G02. |
| H12 | P2 | blank.yml:318–334 historical branch replay fetches expiring artifact from run 47613310280 (retention 14d), special case tied to branch name. Replace with reviewed minimal durable regression fixture (check redistribution permissions), expected SHA and coverage assertions; remove stale branch conditions only after fixture equivalence. One-time rehearsal workflow remains enabled but constrained by exact before SHA; retire via reviewed change after documenting historical evidence. |
| H13 | P2 | domain-parking-audit.yml:3–11,37–52,61–82. Expensive whole scan automatically on same-repo matching path, immutable old state 74dfb873..., fixed inputs, not current baseline; expiry follow-up independent and historical. Separate offline unit/regression from authorized live audit, explicit pinned vs current snapshot modes, bounded scan, complete evidence and no promotion privileges. Parking scanner code/test audit remains open. |
| H14 | P2 | publish_weekly_review.py:80–120,133–171,175–218,225–266: report-only bot branch guards strong; unchanged report retains original provenance; branch push and PR update not atomic, mutable global configuration in cap helper, command subprocess no local timeout. Keep FF/no human overwrite, typed immutable report config, bounded commands, reconcile branch/body interrupted update with receipt and current run status separate from immutable original report. Test cap path, unexpected concurrent edit, interrupted update. |
| H15 | P2 | blank.yml permissions at 77,575,605,656,746,780,831,863,935,957,1058; PR measurement read-only but executes same-repo PR code with sudo on ephemeral runner; dependency setup uses apt and partially pinned pip, mutable ubuntu-latest. Maintain isolation, no secrets/write credentials to PR jobs, pin full dependency lock/check hashes and platform where practical, explicit minimal permissions and job deadlines (collector currently no explicit timeout). Static workflow test uses regex + Python eval and doesn't model GitHub default success()/skip semantics. Add actionlint and tested typed job outcome matrix; do not claim full platform semantics from local evaluator. |

No new demonstrated P0. H01/H04 are concrete config inconsistencies, H03 observed lateness and H06 observed batch failure; others static risks/proposals. No code changed.

## Target DAG

Per-PR: classify changes -> static checks + locked materialization/tool prep -> candidate DAT -> strict gates -> format verification and final stable required result; locked attribution on valid fingerprint change, live research opt-in; no production permissions.

Production serialized: preflight current UTC cycle + ref/receipt verification -> concurrently (a) locked/live input + tool tests/build, (b) verified VPN kit, (c) independent corporate prefetch. Candidate DAT + semantic gate -> concurrent [formats/golden/seal -> publish/verified no-op -> delivery] and [corporate classification -> queue/plan -> separate runner shards -> complete evidence -> state]. Join trusted receipt outcomes, cheap promotion plan; if eligible full validation and exact transaction journal -> publication/delivery; final health status. Empty target set explicit verified NO_TARGETS (not incomplete), never credits unmeasured domain. Retain independent floor, complete evidence, 81/81 delivery. Split jobs only where critical-path benefit exceeds startup/artifact overhead.

## Deduplicated implementation roadmap (proposed separate PRs, not yet implemented)

| PR package | Scope (references) | Acceptance |
|---|---|---|
| R0 | Complete audit ledger: remaining parking/liveness/auxiliary Go/Python, external pinned adapter/inventory and test bodies; reproduce G01/H01/H04 in isolation | Coverage manifest, explicit exclusions/limitations, actual fixture tests |
| R1 | CI correctness / trigger/modes/queue (A01 H01 H02 H04 H05 H10 H11 H15) | internal-only path triggers, matrix all modes/failure/skip/no-target, no production rights PR, no cancellation of write, no regression CI |
| R2 | Recovery correctness G01 and reviewed v11.21 registry G11/G15 | full tracked source offline replay, independent exact pins; no publishing or numbered changes in test |
| R3 | Evidence schema/transaction foundation (D09–13 E09–10 F03 F09–11 H05–07) | typed same-run receipts, exact input identity, no mixed/partial credits, faults at refs and artifact boundaries |
| R4 | Publication recovery (G02–05 G07 G12–14 F11) | exact durable sealed output, missing asset and partial publication replay, stale refs block, immutable numbered guard, 81/81 |
| R5 | Cheap no-op and shared build/provenance (A03/A04 C01–06 C14 F13 H08–09) | same effective input and policy fingerprint, preserve independent coverage and format/golden, benchmark PR 45–60s target conditional |
| R6 | VPN kit and research DAG (A02/A05 D01–05 D11 E01–04 E14–15 H06–08) | separate runners, verified tool kit, complete pair proof, measured setup and scan telemetry, exact plan and retry, benchmark schedule 240–300s conditional |
| R7 | State/registration quality (F01–09 F12/F14/F15) | migration and compatibility, historical receipts immutable, same-day rerun, 20h/27d rules, controlled retries, size/RSS metrics |
| R8 | Source/format/core improvements (B01–15 C07–13 D06–08 E05–08 E11/E13 G08–10) | profiling first, exact DAT/SRS/MRS or explicitly reviewed semantic change, no cache publication bypass, pin/cache integrity, independent gate |
| R9 | Watchdog and controlled automation (H03/H10/H12–14 C15 D15 G06 G11) | explicit UTC cycle with missed/late/duplicate policy, draft-only lock/registry proposals, verified reconciliation, no extra automatic authority |
| R10 | Full comparison and rollout | 10+ representative comparable runs per frequent mode, cold/warm split, p50/p95 with sample size, runner seconds/network/attempts, failure injection; exact byte/typed/golden/81 evidence; staged rollout and rollback plan |

Each package can split further. R1/R2 may proceed independently; R3 before R4 and evidence-related R6 retry; scheduler changes after cycle idempotency/queue contract. G01 likely build failure not yet executed. No automatic merge or production release as part of audit. Preserve Geoip-ru-server unchanged. 120 observations A01–H15, not 120 distinct defects; priorities and packages are engineering proposals. No reliable measured speedup yet. Initial 353s daily target 240–300s and PR85s target45–60s remain hypotheses, not additive savings. Baseline for comparisons must separate scheduled delay from actual runtime.

## Completion state

Nine of ten high-level workstreams initially inspected; this is not 90% of all code/tests nor full audit certification. Remaining: R0 completeness and isolated reproductions, implementation and validation. The eight reports are a traceable initial audit; consolidate confirmed issues with regression fixtures before coding. Next recommended step: R0 close residual review gaps and create focused reproduction/implementation PRs after separate authorization; no production mutation or merge of PR72 in this audit.
