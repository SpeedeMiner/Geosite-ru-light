# Russian canary and post-canary admission

Fixed controls: www.rbc.ru, www.cbr.ru, mail.ru, www.rambler.ru, www.rt.ru.
They are intended as independent domestic operators, not guarantees of
availability or ASN diversity on every DNS snapshot. Only explicitly listed
same-site canonical aliases may be followed. Each control must have strict
verified TLS, trust-store provenance, contentful HTTP 200 and no blocker or
parking markers. The threshold is 3/5 before AND after a measured batch.

The pinned upstream transport increments its successful-exit quota before
calling test_target. Its original file hashes are verified by the pinned
research adapter. The local fail-closed admission hook inserts one callback
after corroborated exit metadata but before the quota increment, bounded by
the existing attempt/run deadline with four seconds reserved for the cached
target callback. Rejected post-canary attempts consume attempt budget, not
the two-exit quota, and their observations never reach the output. The original
adapter continues to reject repeated ASNs. No upstream repository edits, no
network isolation changes and no increased attempt or run budgets. A complete
negative batch on two healthy exits remains valid evidence.
