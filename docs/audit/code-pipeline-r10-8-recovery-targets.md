# R10.8 — measured results and exact recovery target validation

Parent #112 22a251eb57af4117e418d2bba225c456ece4d729:
build CI 48304679056 succeeded (job 148305825078), including ten
measured pairs and one warm-up pair with exact output checks.
Watchdog and proposal CI succeeded. Parking audit job succeeded, but
expiry-followup 148305822652 failed because registry confirmation was
not established for xn--90aifd0az.shop. This is inconclusive registration,
not proof of nonregistration; no exclusion or weakening of this check.

Actual logged warm-input medians (seconds):
| Stage | Baseline p50 | Optimized p50 | Speedup |
|---|---:|---:|---:|
| DAT | 1.277756 | 1.072258 | 1.192 |
| Projection | 0.058582 | 0.016578 | 3.534 |
| Gate | 0.029253 | 0.028841 | 1.014 |
| SRS | 0.546951 | 0.439663 | 1.244 |
| MRS | 0.554363 | 0.460890 | 1.203 |
| Attribution | 25.864390 | 16.106175 | 1.606 |
| Sum | 28.338122 | 18.117459 | 1.564 |

Total p95 28.494581 -> 18.328620 seconds (1.555x); total median
reduction 36.07%. Raw ten samples and full statistics retained in
benchmark-r10-7-2026-12-09.json, extracted from actual CI log.
Same runner, warm locked inputs, p95 at n=10 is max. Attribution
dominates this benchmark but is not representative of scheduled daily
production; no full-pipeline, live VPN, cold-cache or delivery speedup.

## Recovery hardening

Previously v2 journal target validation verified listed applied rows
but did not prove unrelated rows/files were unchanged. Now validate
exact source State and row digests, unique operations, correct ready
status and typed rule, previous cycle usage independently reconciled
from committed receipts, cap limits, and UTC applied timestamp.
Reconstruct logical target by changing only the receipted rows' status,
applied_commit and applied_at. Reject every other State change.
Require new regular receipt, restrict target main diff to the known
local/approved lists and exclusion registries, replay trusted apply_files
on base blobs in isolated temporary directory and compare exact target
bytes. No target code execution. Reject compact State writes; schema 1
legacy journal retains prior contract, scheduled recovery requires v2.
Strict JSON parser rejects duplicate keys/nonfinite receipt values.
Three local Git fault regression methods cover altered State evidence,
unreceipted main files/edits and changed source row digest. Existing
atomic ref, interrupted publication and scheduled recovery tests remain.

This validates transition consistency, not fresh DNS/VPN/registry
proof or full independent reconstruction of the original promotion
planner and sealed DAT. Actual GitHub multi-ref atomic support and
remote release/CDN fault injection remain unverified; no production
or external test refs written. No manual approval added to automatic
production. CI pending. Next: validate this hardening and isolate
remaining remote recovery risks, readiness review and rollout.
