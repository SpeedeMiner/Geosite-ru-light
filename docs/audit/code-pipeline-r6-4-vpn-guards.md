# R6.4 — pinned VPN transport deadline and ASN conflict guards

PR #91 CI 48266109190 passed build, corporate audit, toolkit; live VPN skipped.
Rechecked the pinned Geoip-ru-server transport 30e797f05ddb8e38ccc2c44938b64846b4fce2fb:
vpn_gate.py 1475–1500 replaces a previous SIGALRM with the inner timeout,
and 1877–1912 checks IP/country equality but selects the first nonzero ASN.
The research adapter at c84fc559 validates the exact transport file SHA-256
822339eb26925e8142256027a2124e4211b6acbca284275d4877830002bd1c66 before attach.

Install local in-memory guards after that existing validation; independently
check the pinned transport bytes and exact metadata source anchor. Reject
disagreement among the nonzero ASN values from IP metadata services before
the upstream RIPEstat reconciliation/admission. Existing IP/country checks,
RIPEstat conflict checks, exit uniqueness and canary/TLS rules stay intact.
A missing ASN is not a conflict and may still be reconciled as before; this
does not establish consensus across all possible origin ASNs or fix ambiguous
MOAS/ASN parser behavior. No extra metadata requests.

NestedDeadline uses the earliest absolute monotonic deadline across nested
calls, main-thread SIGALRM, restoration of parent deadline/handler and a
post-callback deadline check. Refuse unexpected external timer. Retain existing
TimeoutError handlers and outer job timeout. This fixes helper nesting, not
every possible blocking native call, OpenVPN cleanup, or entire attempt
hard deadline. A callback suppressing exceptions indefinitely is not bounded
by this helper alone. Preserve existing 6 real-attempt and 10 ASN-skip caps,
360s run and 120s attempt budgets and isolated runner. No production speedup
claimed; failure paths may stop earlier and reject previously accepted exits.

Regression tests use real process alarms with synthetic sleeps, and a
separate offline CI smoke test imports the actual hash-pinned module, injects
mock metadata only, checks conflicting/agreeing/missing ASN and nested alarms.
No VPN sessions, no changes to upstream repo. Reconcile with R3 and other R6
PRs before deployment; evaluate real failure-rate and wall-time in a later
authorized rehearsal. No automatic retry of incomplete evidence or cap changes.
