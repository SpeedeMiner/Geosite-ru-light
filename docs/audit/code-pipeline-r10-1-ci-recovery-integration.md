# R10.1 — first combined integration: R1 + R2

Baseline main 3aeef354ea9aae7c06753e77b4c286132fc1d096. R9.5 #105 corrected policy head
594b12dd156f67324507a4a80f24ad16ae4a5cdd passed both CI runs
48291713251 and 48291713238. Autonomous daily live-source rolling/CDN
publication and evidence-based Auto-Promotion remain the governing policy.
No supplemental source-pin proposal, human approval or watchdog may
become a prerequisite for otherwise eligible routine publication.

Integrate four independent PRs:
| PR | Exact head | Scope |
|---|---|---|
| 73 | 15b6ec7286e7644e9cfd07e1eee3cc2ddba63b89 | internal paths, unified VPN research eligibility |
| 74 | 8d9cc91f0ec40fa9e9f55a69c9271546029b419e | isolated PR concurrency and serialized production queue |
| 75 | 7a2503079ee64711b2170695eb20abadb04a5c08 | offline replay and internal package completeness |
| 76 | 7b049dc02937199fc88a9e542b6987e85ab36d6e | numbered v11.21 recovery registry, append verification |

All four are independent of each other relative to the same main SHA
(do not infer stack ancestry solely from PR number).
Reconstructed each workflow patch against exact base line context and
compared it byte-for-byte to its individual head's workflow. Union of
12 nonoverlapping edits after exact deduplication (shared fetch-depth).
Other eight files use exact Git blob IDs from the respective comparisons.
Combined tree 2db8ca2ef2495fb7d8c565f5fdc094b9c6f1e97c; integration
commit 832fd015a7029972185b3fc27bc0126e0957b01b has main as first
parent plus the four pinned heads. No production ref update.
Normal PR CI, no live VPN or publish, verify recovery registry and
offline replay, ordinary semantic/format/golden/attribution checks.

## Remaining integration

Open PRs 73–105 comprise 33 implementation proposals, plus audit #72.
Independent tip comparison shows the principal shared-file conflict
areas: blank.yml, apply_auto_promotion.py, augment_weekly_vpn_plan.py,
weekly_vpn_collect.py, weekly_vpn_utls.py and geosite-delta/main.go.
That comparison was a subset (15 heads); it is not an exhaustive
conflict proof. Inspect ancestry and exact source for each subsequent
stage. Do not silently drop independent changes.

1. R3 strict evidence + R4 journal/recovery, then R6 balanced partition
   and toolkit, R7 codec/readers/queue. Retain all independent evidence
   checks, use balanced planned_batches in strict collector, adapt journal
   reader to logical state, keep compact writes off until migration proof.
2. Integrate R5 attribution scope/reuse and R8 core/formats/strict
   candidates, reconcile common workflow and one-pass projection decoder.
3. Integrate R9 watchdog/review/fixtures/source metadata. Keep monitor and
   metadata independent from production gating; connect verified recovery
   evidence before any incident resolution or auto-recovery deployment.
4. Consolidated read-only PR test, fault injection, repeatable benchmark
   matrix (at least ten comparable runs for p50/p95), compare actual typed
   semantics, formats, golden assertions and delivery proof. No claims of
   aggregate speedup yet. Preserve numbered release immutability and
   existing automatic production behavior. Explicit rollout approval
   is for deploying this code, not daily source/release updates.

Do not merge individual overlapping PRs into production as an integration
strategy. Existing historical audit and review PRs #45/#46/#60 untouched.
No live production runs or release writes initiated.
