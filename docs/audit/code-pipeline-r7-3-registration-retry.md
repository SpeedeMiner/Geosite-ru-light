# R7.3 — registration retry scheduling

The observed State at b82d7d6912b47fc86d413d1eecdc8e8306227496 contains
250 domains, 23 inconclusive registration results, one unregistered result
and no pending registration rows. This is a snapshot, not a request-rate
measurement. Existing daily negative streaks may trigger another 45-second
registry subprocess on each credited day, including after inconclusive
results.

Add a scheduling-only retry hint for daily rows: three days after
inconclusive, seven days after registered. Retain it only across the same
negative streak, same source/rule and verdict; discard on streak reset,
positive evidence or changed scope. An unregistered result has no cooldown
hint. A due check must use the current authoritative DNS + RDAP/WHOIS
procedure. Never copy old registry evidence into a new credited cycle.
Pending rows remain durable. Exact interval validation prevents arbitrary
long postponement. Same-day retry lock, 40 checks maximum, four workers,
360s aggregate budget, 45s per domain, and original 27-day/four-cycle archive
threshold are unchanged. Nine-day rotation still permits the next regular
archive check. Legacy weekly state is unaffected.

The 3/7-day policy is a conservative design choice, not a measured optimal
interval. It can delay recognition of a newly expired registered domain.
No cross-host negative-result reuse, no automatic exclusion from a retry
hint, no network or production State mutation. Old rows receive hints only
after a fresh check. Five regression methods cover cooldown, recovery,
tampering, same-day idempotence and archive cadence.

Stacked on corrected R7.2 (#94 commit 48356c95): validate saved-cycle
constraints before inspecting the compact-state write guard. Parking audit
had passed but initial main CI failed on synthetic invalid-state fixtures.
Combined R3/R4/R7 integration remains required; schema 3 is not enabled.
