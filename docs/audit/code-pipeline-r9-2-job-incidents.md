# R9.2 — attempt-bound job observations and incident proposals (H05/H10)

Stacked on R9.1 #101 d2168492ce79eb6327eab01c170ae7d6621d5cdb.
Both #101 workflows passed (build 48286544769 and watchdog 48286545233).
Read-only API observation of Dec 7–9, all run attempt 1, 14 jobs each:
47759479739 failed VPN shard 2 and collector; quarantine and promotion
skipped. 48030688359 publish and delivery jobs succeeded. 48268629337
publish and delivery skipped; run success alone is not delivery proof.
Minimal exact API metadata is preserved in
tests/fixtures/schedule-incidents-2026-12-09.json for offline regression.

Watchdog retrieves completed run jobs through the exact run/attempt
endpoint, maximum six completed runs, one complete page (100 jobs max)
per run, timeout 20s per request. Reject incomplete inventories, duplicate
job IDs, mixed attempt/source SHA/run ID, nonterminal jobs in completed
runs. No claim that every logical job ran: partial reruns can omit jobs
from earlier attempts. Absent/ambiguous/skipped job conclusions remain
distinct; even successful delivery job is not verified receipt evidence.

Generate stable incident keys from workflow ID, observed UTC creation
date, run ID and incident kind. Missing/duplicate run incidents use date;
late creation uses run ID; related run/job failures consolidate into one
execution incident. Fingerprints exclude observation time; changed attempt
or failure details change fingerprint, not incident key. Offline
--previous snapshot comparison distinguishes new, changed, unchanged,
no longer observed (unverified), and outside the three-day window.
A disappearing incident is never automatic closure; late events remain
historical facts. Six new test methods include exact historical fixture.

Production watchdog remains read-only. Report/summary and artifact only;
stable keys enable a future issue writer, but no persistent dedup across
GitHub issues yet. No issue creation/comment/closure, release/state
mutation or dispatch. Verified recovery requires independent R3/R4
delivery and State receipt validation, not Actions success; deferred until
combined integration. Existing schedule-alert unchanged. No production
merge. Next: reconcile weekly review publication, stale fixtures and
draft-only source lock/registry proposals.
