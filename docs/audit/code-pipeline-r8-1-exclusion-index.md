# R8.1 — indexed forbidden RU subtrees (B01)

R7.2 #94 corrected build 48279248534 and parking audit 48279248490 succeeded.
R7.3 #95 build 48279687460 succeeded. Its separate read-only parking
follow-up 48279687619 failed because independent registry confirmation for
xn--90aifd0az.shop was not established; retain the failure and do not infer
non-registration. Artifact 16271655877 preserves the follow-up.

Implement audit B01 against main 3aeef354ea9aae7c06753e77b4c286132fc1d096
in an independent draft PR. Construct a read-only exact-name and ancestor
index once from the same ordered exclusion list. Resolve descendant-of-apex
for all types and suffix-covers-apex only for RootDomain, preserving the
earliest original match even on overlaps. No new normalization, IDN
conversion, list changes, or semantics. Lookup cost scales with label
count instead of list length and avoids per-lookup list concatenation.

Regression tests compare the old linear algorithm including first-match
diagnostics, actual names/aliases, parents/children, overlapping synthetic
rules, unusual strings and all four domain types. Fuzz seeds are run by
ordinary go test; extended fuzzing remains optional. Benchmarks report
allocations and ns/op, three 200ms repetitions per implementation.
PR CI builds original pinned filter separately and compares exact DAT,
new-positive report and suppression TSV on the same materialized inputs.
Existing validation, independent semantic gate, golden tests and formats
remain mandatory. No measured gain until CI; microbenchmark results do
not represent full workflow acceleration. No merge or production dispatch.
Next: B08 projection ledger index and B07 single decode, separate tests.
