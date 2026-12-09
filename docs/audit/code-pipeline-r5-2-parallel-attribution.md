# R5.2 — bounded parallel source attribution

Depends on PR #86 (6fe0eaf0); keep base main for ordinary PR CI and reconcile before acceptance.

Use two concurrent workers by default, configurable 1–4. Each ablation gets
its own generated manifest, merged local input, DAT, new-sources report,
suppression report and independent Go comparator report. Shared source
files, policy and placeholder files are read-only. Working directory remains
the project root for existing relative read dependencies. No process-wide
environment changes. The original control must still match baseline bytes.
Results retain the original row ordering and JSON schema.

On PRs changing either attribution implementation, or with the
source-attribution label, run a sequential reference on the same materialized
inputs and compare every row and per-ablation DAT SHA-256. The live comparison
retains its existing optional/continue-on-error status; the locked comparison
is mandatory. Logs record both elapsed times and their ratio, excluding the
control and source fetch. This validation temporarily increases work for
implementation PRs. Normal relevant PRs run just the parallel version.
No speedup claim until CI measurements arrive; two workers is a conservative
starting choice and thread contention/runner memory may limit acceleration.

Tests exercise simultaneous output isolation, deterministic ordering and
digest mismatch rejection with stubbed builder/comparator. CI comparison
uses the real compiled tools and real materialized sources. No production
publish, cache authorization, semantic gate changes or VPN dispatch.
