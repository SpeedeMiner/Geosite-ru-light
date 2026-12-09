# R10.5 — integrated build and core optimizations (R5/R8)

Parent #109 774d1c49fb940f22031ba6681371b8150b1e7d42 passed both CI
48298138184 (including real offline toolkit roundtrip) and parking audit
48298138527. Recovery, live VPN and production writers were skipped.

Merged into a separate integration tree:
| Stack | Exact head |
|---|---|
| R5 #86–88 | d698ac53b8a69cc3ac3862b928d9daf385539aa5 |
| R8.1 #96 | c531350173462c017d6fad9ab75276148a68a0c2 |
| R8.2 #97 | 6f6050fbfe63d5ffe2cef96619ccf2ad9c8a4843 |
| R8.3 #98 | 1260812c22838e9d226a61c3219d1a31aad72686 |
| R8.4 #99 | c7f43187b2576fe2487e9f1e2f554207d213ca91 |
| R8.5 #100 | 8c3d947934967d67f2a47b7fb9d41d92a365861b |

Initial tree 62081d85aa0688caa147edd489bcb47c502b5ffe, commit
773fa0e210b57d061d0db88dd7765a9b90e22baa. 34 exact source/document
blobs, explicitly reconciled blank.yml and geosite-delta/main.go.
The two main.go patches were independently reconstructed against the
common base and checked byte-for-byte against original heads; five
nonoverlapping edits preserve decodeWithProto and structured gate
outcomes. Strict candidate decode remains independent of historical
rolling/floor parsing and the existing filter validator.

Workflow retains prior integration controls. Observational fingerprint
does not authorize publication or cache reuse. Attribution scope,
bounded parallel ablations and same-run verified control reuse remain.
Enable existing branch-gated R8 comparisons in this PR: original vs
indexed exclusions DAT/reports, original vs indexed projection
DAT/report, three v2fly manifest outputs, sequential vs parallel
SRS/MRS exact bytes, plus original locked offline recovery and historical
State shadow roundtrip. Existing attribution comparison enabled by
relevant code diff. No new manual approval or supplemental gate for
daily rolling publication. No workflow writer changes beyond already
integrated R1–R4/R10.3.

These are combined correctness tests and local microbenchmarks, not a
measurement of complete pipeline acceleration. Benchmark overhead is
deliberately limited to PRs. Live source attribution remains diagnostic
and may fail independently. Actual combined CI outcomes not yet known.
No live VPN, production dispatch, merge or publication initiated.
Next R10.6: integrate R9 watchdog, review reconciliation, permanent
regression and source observation; explicitly update workflow inventory
and distinguish recovery-only scheduled runs from ordinary builds.
