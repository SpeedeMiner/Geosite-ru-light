# R6.3 — balanced VPN batches

PR #90 passed build, corporate audit and real toolkit/offline wheelhouse CI
48264893809; live measurement was skipped. Based on that exact head.

Keep target selection, priority, daily rotation, candidate caps, order and
minimum shard count unchanged. Split only the final effective plan into
contiguous balanced slices. For 41 targets: 20/20/1 becomes 14/14/13;
74: 20/20/20/14 becomes 19/19/18/18. For 80 targets it remains 20/20/20/20.
These are count balances, not measured latency improvements. All targets
remain present exactly once, max 20 per shard, and each retains two verified
independent exits and the same canary/TLS rules and time budgets.

The final manifest records batch_policy=balanced-contiguous-v1. The
pre-measurement CLI and collector reconstruct the exact ordered rows from
the manifest; modified fields, reordered rows, unknown policies and incorrect
counts fail closed. Base plan and historical reader remain compatible.
Tests cover every daily size 0–80, bounds, duplicates, historical layout
and changed TSV metadata. No live VPN or production writes.

Integration blocker: PR #79 strict collector currently reconstructs legacy
slices via targets[i*BATCH_SIZE:(i+1)*BATCH_SIZE]. During combined R3/R6
integration replace that reconstruction with planned_batches(manifest)[i],
retaining the exact evidence contract, plan/batch SHA, per-exit receipts and
complete distinct pair requirements. Do not deploy this PR independently of
that reconciliation. R3 strict plan identity and evidence remain mandatory.

Do not tune attempt caps or collapse namespaces based on target counts.
R0 external adapter ASN disagreement and nested SIGALRM findings require
separate reproducible review; no change to Geoip-ru-server. The current
max six charged attempts, skip cap, per-attempt/outer timeouts and two
independent admitted exits remain unchanged. Benchmark a combined rehearsal
before claiming wall-time gains.
