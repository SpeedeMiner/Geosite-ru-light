# R8.5 — strict candidate decoding and structured gate results (B06/B15)

Independent draft based on main 3aeef354ea9aae7c06753e77b4c286132fc1d096.
R8.3 #98 CI 48283674675 passed: 18/18 SRS and 18/18 MRS binaries
identical to sequential. Compile/roundtrip measurements SRS 0.666 -> 0.341s
(1.95x), MRS 0.637 -> 0.356s (1.79x). R8.4 #99 CI 48283929854 passed:
three outputs identical, median 54.430 -> 52.355 ms (~3.8% faster).
These are phase measurements, not full-workflow improvements.

The new Go candidate decoder validates protobuf wire fields directly, before
any map deduplication: known field numbers and wire types, one category name
per message, one type and value per domain, supported Full/RootDomain only,
no attributes or unknown fields, no duplicates, empty rules/categories,
invalid UTF-8 or noncanonical normalized names. Exact and suffix types
remain distinct. Full hostname grammar, category count/order, redundancy,
golden routing and independent builder/format validators remain separate
checks; this decoder is not a replacement for them. Historical/source
decoder remains tolerant, including the internal published-baseline check
in live-review mode. New release and promotion candidates use strict decode;
live drift recheck is strict as well. Projection research admission and
single-read integration with R8.2 #97 remain a separate reconciliation.

Release CLI emits one SEMANTIC_GATE_RESULT JSON record with schema, mode,
status, exit code, reason and pending rules. Existing codes 0/1/3/4 and
stderr prefixes retained. JSON is diagnostic (authorization=false); the
workflow still uses the original exit-code gate and independent checks.
No digest binding or complete delta payload yet; do not treat as a signed
receipt or a machine authorization. No policy change for well-formed
candidates. Malformed candidates now fail before review classification.

Wire fixtures cover duplicate singular fields, unknown fields, attributes,
empty values, noncanonical values, unsupported types, truncation, duplicate
rules and historical compatibility. Outcome tests cover strict vs live
review classification. One floor-loss fixture uses nonempty candidate RU
so it still isolates the intended historical-floor failure.
No production writes or merge. Ordinary CI verifies real locked candidate
and all existing gates. Combined integration remains required.
