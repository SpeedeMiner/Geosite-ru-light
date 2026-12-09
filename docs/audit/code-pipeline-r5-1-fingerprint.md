# R5.1 — conservative attribution scope and DAT input observation

Baseline: run 48257969211, build job 148144309096. Locked attribution starts
08:08:59.008 UTC and the final ablation logs at 08:09:16.839 (17.83 s).
Live attribution starts 08:09:16.960 and final ablation logs at 08:09:38.689
(21.73 s). Approximately 39.6 s combined on that runner, not a controlled
before/after benchmark. Each attribution performs a control plus 13 ablations.

The PR merge tree and its first parent are compared using exact tracked tree
entries, with only ordinary non-executable docs/audit/*.md excluded. A nonempty
change restricted to these files can omit the two expensive supplemental
attribution steps. No data, internal packages, tools, other docs, workflows,
symlinks, executable docs or unknown paths qualify. The source-attribution
label forces a full audit. Missing scope or failed scope computation defaults
to full attribution. The scope receipt records the decision; omission does
not imply live-source identity or new measurements. All actual production
checks and source freshness gates remain unchanged.

The shadow fingerprint records the actual materialized ten inputs, their
sizes and SHA-256, hashed configured source URLs, external v2fly revision
and tree digest, tracked repository projection, local allow/block and
approved policy bytes, compiled filter/comparator digests, minimum RU and
selected toolchain metadata. It is captured before projection of the live
DAT. It is deliberately marked authorization=false. It is not a complete
hermetic cache key: it does not bind every environment variable, runner
dependency, source freshness receipt, gate anchor, format converter or
distribution state. No cached DAT, no skipping build/semantic checks, no
reuse of release permission, no change to production no-op checks. Failure
of observational fingerprinting never skips the real build.

Next: benchmark comparable ordinary and audit-only PRs once this change is
in the base workflow; parallelize attribution with isolated per-ablation
workspaces and byte-identical reports; design an independently checked
build cache only after completing dependency inventory and deterministic
fingerprint tests. Compare cold/warm runner seconds as well as wall time.
