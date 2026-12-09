# R9.1 — independent read-only schedule watchdog (H03/H10)

Based on main 3aeef354ea9aae7c06753e77b4c286132fc1d096.
R8.5 #100 CI 48285290293 succeeded (build and corporate; live skipped).
Observed via GitHub API: production workflow ID 367492053, path
.github/workflows/blank.yml. Exact main/schedule creation-date range
2026-12-07..2026-12-09 returned three distinct runs:
- 47759479739, Dec 7 05:52:18 UTC, failure.
- 48030688359, Dec 8 09:33:49 UTC, success, 357s created-to-updated.
- 48268629337, Dec 9 09:14:04 UTC, success, 367s created-to-updated.
Current production schedule remains 00:00 UTC. Observed late creation is
not proof of the cause or exact intended scheduler slot.

Separate watchdog workflow at 13:47 UTC, manual observation on main,
offline tests on PR. Read-only contents/actions permissions, independent
concurrency group, pinned actions, bounded API timeout, no issue/write
token, no production dispatch. Query three UTC dates, require complete
one-page inventory (max 100) and validate workflow identity, event, branch,
timestamps and run identities. Invalid/incomplete input fails the
observation, never becomes a missing-cycle assertion. Other scheduled
workflows are ignored. Retried run IDs are not counted as duplicate runs.

Report per creation date: within grace / not observed / queued / active /
overdue / multiple runs / completed conclusion; preserve per-run
attempt, source SHA, timing and alerts. Thresholds chosen conservatively:
late creation >=2h, not observed >=12h, queued >=1h, active >=2h.
Report is diagnostic (authorization=false, delivery_verified=false);
Actions success alone does not prove delivery, State credit or job-level
completeness. Warnings and JSON artifact/summary, not automatic incident
creation or recovery. A valid observation can succeed with warnings.

Limitations: API does not expose intended cron slot, so a delayed run
crossing midnight cannot be assigned to an earlier intended slot with
certainty. Watchdog scheduling itself can be delayed/dropped by GitHub.
No independent external SLA guarantee. Three dates only, no backdated
state credit. Current cron unchanged; consider off-hour production cron
only after combined R1/R3/R4 integration. Six offline test methods, no
live watchdog execution before deployment. No production writes or merge.
Next R9.2: job-level receipts and deduplicated incidents with verified
resolution; avoid reopening/closing unrelated issues.
