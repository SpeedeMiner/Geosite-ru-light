# R8.4 — shared v2fly category graph (B12)

Independent draft based on main 3aeef354ea9aae7c06753e77b4c286132fc1d096.
The old manifest generator reads overlapping category files twice for
selection and positive direct suffix extraction. CategoryGraph caches the
comment-stripped nonempty lines once per generation, including missing
files. Both traversals retain their own visited sets and deliberately
different include grammars (selection accepts whitespace after include:,
direct extraction requires a single token). Negative categories, selective
attributes, optional roots, IDNA handling, output ordering and all three
output schemas remain unchanged. No new source or policy expansion.

Strict UTF-8 is a deliberate fail-closed change: malformed data no longer
has bytes silently removed. The graph is local to one process; not a
persistent cache or release authorization. No graph-wide atomic snapshot
against an external concurrent writer, so inputs must remain stable.
The current generator remains a CLI script; full pure-function conversion
and strict DAT candidate decoding are deferred.

Tests verify one read, distinct include parsing, selective include rejection
and malformed UTF-8. PR CI runs original pinned script and new script three
times each, alternating order in isolated output directories against the
same v2fly checkout. All three output files must match byte for byte; logs
include median elapsed time and SHA-256. Existing DAT/semantic/format checks
remain mandatory. Timing includes interpreter startup, not entire workflow.

R8.3 #98 initially failed workflow validation because comparison flags
introduced a duplicate env key in both format steps. Fixed in 1260812c22838e9d226a61c3219d1a31aad72686;
rerun pending. R8.4 independent of #98. No production changes or merges.
