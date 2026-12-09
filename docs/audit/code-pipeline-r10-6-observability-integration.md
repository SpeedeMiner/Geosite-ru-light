# R10.6 — integrated R9 observability and review protection

Parent #110 e2e178fd7547950c7edfcb41c27d36a852930340 passed both CI
48299546078 and parking audit 48299546444. Build job 148287857561:
source graph 3/3 exact, exclusion DAT and both reports exact,
projection DAT and semantic report exact, SRS 18/18 exact (1.916x),
MRS 18/18 exact (1.812x), historical State digest verified,
strict semantic gate passed, locked/live attribution comparison
steps succeeded. Offline toolkit and corporate audit passed; production
jobs skipped. Format timings are one combined PR measurement,
not overall pipeline speedup.

Integrate exact R9 heads #102 c4cc59c324efc7721f97b865ffabd6d0a3b89951
(includes #101), #103 addf7b109af376b6bfcb30d1791250a68e632a8e,
#104 07dc5da8a0d4339a501b62b40ca5949b0999e5f2,
#105 594b12dd156f67324507a4a80f24ad16ae4a5cdd.
Initial tree 8e060500d8440607b9d93794bea3843230ed0624, commit
9e13add57b29c04b93d5cfd582e90ec4d79045bd; 14 exact source/document
blobs and five reconciled files. First parent #110 plus exact four tips.

- Separate read-only watchdog and source-lock observation workflows
  remain independent of production and its writer concurrency group.
  Inventory regression updated to enumerate five workflows and reject
  write permissions, workflow dispatch and pull_request_target in the
  new observers.
- Watchdog records recovery and toolkit job conclusions. A successful
  first-attempt run with recovery success and explicit skipped build,
  publish and post-publish is recovery_only_observed, NOT normal
  build success. Partial reruns or missing job evidence remain
  build_not_confirmed. No job status establishes actual recovery
  disposition or delivery proof. New regression covers these cases.
- Preserve report-only Review PR repair and manual-edit protections.
  Legacy REST PATCH race still exists; not a transactional CAS.
- Durable synthetic Go regression is ordinary CI; original historical
  DAT replay remains opt-in. Preserve exact comparison and historical
  State shadow on this integration branch too.
- Source-lock observation is metadata for reproducibility only and
  never an approval step for autonomous live-source rolling release.

All R1–R9 implementation proposal stacks (#73–105) are represented
in this integration; this is not yet a deployment decision. Persistent
incident deduplication/closure by independent proof, compact State
migration, exact live recovery fault testing and final semantic
reconstruction remain outstanding. No production ref mutation or live
VPN sessions. Next R10.7: validate combined CI, inventory remaining
blockers and run repeated comparable read-only measurements (>=10
samples for p50/p95, distinguish PR verification overhead from normal
production). Do not infer full runtime improvement from microbenchmarks
or deploy overlapping drafts individually. Preserve automatic daily
updates without owner approvals.
