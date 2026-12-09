# R10.4 — integrate R6 VPN and R7 State changes with R1–R4

Parent #108 95d7dc3c6731301595274cdb2171344e6c73024f passed CI
48296016993. Integrated R6 #89–92 at 2fe50fd6634a913e53128cb1409465c1a4a6984c
and R7 #93–95 at 2c2ddf3c32afdb01affde50114e91fd73a455c55, whose R3
ancestor is already integrated. Initial combined commit
514ac0511378bbdb7e540860332715bf2950a062, tree
10d171f7b89426c172e88614c919bfb64d13f161. Twenty exact nonoverlapping
source/document blobs and ten explicitly reconciled files.

- Shared verified toolkit and same-run sealed Python wheels retained.
  Use centralized R1 research eligibility for toolkit and measure;
  ordinary PR toolkit roundtrip remains offline (no VPN sessions).
  Preserve strict R3 event/run/attempt binding and exit receipt artifacts.
  Schedule alert includes toolkit and recovery. No new writer lane.
- R6 final balanced partition and strict R3 collector now use the same
  planned_batches policy. Keep exact ordered TSV comparison and all
  per-shard plan/batch/receipt checks. Legacy partition is still readable.
  Additional regression exercises 21 synthetic targets (11/10), two
  independently verified exits per shard, and rejects swapped target.
- Retain nested timeout and conflicting-ASN guard, wheel verification
  before privilege and after apt, and independently isolated VPN shards.
- R7 reader expands schema 3 into the original logical State; journal
  target validation now reads through that codec too. Compact writes
  remain deliberately disabled in State and promotion writers until a
  separate verified migration. Adapt local Git test fixtures to contain
  valid seeded schema-1 State rather than weakening the reader.
- Retain R7 bounded registration retry hints (3/7 days), original proof
  requirements and historical State digest verification. Historical shadow
  roundtrip enabled for this integration PR; no production migration.

No claim of combined runtime gain until comparable measurements.
No live VPN session, production writes, merge or dispatch. Actual
GitHub recovery fault handling and atomic multi-ref support remain
deployment checks. Production remains autonomous; no additional owner
approval for routine updates. Next: R5/R8 attribution and core
integration, then R9 read-only observability and review hardening.
