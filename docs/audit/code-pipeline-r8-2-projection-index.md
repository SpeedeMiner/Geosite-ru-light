# R8.2 — projection index and one-pass DAT decoding (B07/B08)

Independent draft based on main 3aeef354ea9aae7c06753e77b4c286132fc1d096.
The old projection read and unmarshaled rolling/research DAT twice: once for
semantic indexed views, again for raw protobuf output. decodeWithProto now
returns both from a single read and unmarshal per file. Existing decode
callers retain their API and tolerant historical normalization; strict
candidate decoder hardening is a separate task. No normalization policy change.
The normalized semantic map is independent of later raw protobuf mutation.

Index hold/reject ledger decisions once. Full rules are rejected on exact
match; RootDomain also rejects ancestors of held/rejected hosts. Preserve
raw string comparisons, including case, IDN, trailing dot and label boundaries.
Do not broaden the deny policy to all descendants of held names. Independent
release-check against rolling and immutable floor remains mandatory.

Tests compare exact decisions with original linear admission and check both
raw and normalized decoded views. Synthetic 512-entry benchmark measures
lookup only, excluding one-time index construction. CI runs three 200ms
repetitions with allocation counts, and builds original pinned delta
separately; compare projected DAT and report byte-for-byte on the same
verified rolling and locked candidate. No production writes or network VPN.
Full workflow speedup and peak RSS are not yet measured.

R8.1 #96 initially did not register a PR job: malformed workflow generated
by literal dollar regex replacement. Corrected workflow at c531350173462c017d6fad9ab75276148a68a0c2; rerun pending. R8.2 independent of that PR.
Next: B10/B11 format compilation parallelism with isolated workspaces and
independent roundtrip checks.
