# R7.1 — lossless State storage experiment

R6.4 PR #92 CI 48268868450 passed build, toolkit and corporate audit.
No live measurement. R7.1 is stacked on R3.3 #79 rather than R6, because
the State persistence contract belongs to R3; reconcile stacks later.

Read-only inspection of State commit 27681088c073ec6f018919c1748d0a0f8350da27:
schema 2, 215 domains, 994197 characters in stored JSON, 370 occurrences of
non-null core_snapshot objects, four distinct values. Historical receipts
and previous-cycle baselines must stay intact.

Proposed schema 3 is a storage envelope only. Deduplicate core_snapshot
objects by SHA-256 of canonical JSON, leave all other fields intact.
Decode validates exact table hashes, reference placement, no unused or
unknown entries, logical state digest, size limits and canonical roundtrip,
and creates independent copies. Reject ambiguous nested/reserved references,
duplicate JSON keys and nonfinite values. Preserve the logical schema 1/2
and existing validator. No credit changes, migration or evidence deletion.

CI adds a read-only roundtrip of the exact pinned historical State and logs
old/new pretty JSON byte counts, logical digest, and unique object count.
Six offline test methods cover corruption and independent copies. No writer
or reader is switched over; no deployment or state mutation. Hashes are
integrity, not authorization. Current-size reduction is pending actual CI.

Next: inventory all readers/writers (persist, promotion state_commit,
journal validation, parking/audit utilities, saved-state/report digests),
integrate transparent decode while keeping logical row digest unchanged,
then an explicitly reviewed migration with reversible storage and combined
R3/R4/R7 CI. Do not enable schema 3 in production until all readers can
expand it and rollback is demonstrated. Git history compression may already
remove repeated bytes, so serialized savings do not imply equal disk/CPU
savings. 
