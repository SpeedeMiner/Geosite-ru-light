# R8.3 — bounded category export (B10/B11)

Independent of R8.1 and R8.2, based on main 3aeef354.
R8.1 #96 CI 48281674635 succeeded: median 3871 -> 68.40 ns/op
(56.6x), 5680 -> 0 B/op and 7 -> 0 allocs/op; DAT and both reports
identical. R8.2 #97 CI 48282008985 succeeded: synthetic 512-entry
ledger median 6570 -> 12.92 ns/op (508.5x); projected DAT and report
identical. These are lookup microbenchmarks, not full pipeline acceleration.

SRS and MRS keep their pinned compilers, strict typed roundtrip and golden
routing checks. Two workers by default, configurable 1..4. Each category
gets its own source, binary and decompiled file within a unique temporary
directory. Each subprocess has a 60-second timeout. Join outstanding work
before cleanup; no final files or checksum change before all category
roundtrips succeed. Final checksums stay sorted; final multi-file rename
is not an atomic transaction. Existing bundle validation remains mandatory.

PR-only --compare-sequential repeats all category compilations on the same
DAT and compiler; exact binary comparison precedes publication of staged
files. This validation adds work only in the comparison run. Timing covers
compile/decompile/roundtrip/staging path checks, not downloads or full job.
SRS gains symmetric offline --sing-box-archive support, with unchanged
pinned SHA-256 verification before extraction. No persistent cache.
Tests exercise isolation, late failure, byte mismatch, invalid worker count,
incorrect compiler archive; existing tests still check late roundtrip failure.
Real compiler byte equality and speedup await CI. No production writes,
merge, or live VPN. Two formats still execute as separate sequential
workflow steps to avoid oversubscribing the runner.
