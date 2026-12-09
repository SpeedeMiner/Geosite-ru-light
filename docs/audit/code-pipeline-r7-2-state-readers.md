# R7.2 — reader compatibility and reversible offline migration

R7.1 CI 48274090133 passed 200 Python tests. Pinned State
27681088c073ec6f018919c1748d0a0f8350da27 round-tripped exactly:
994197 -> 690658 bytes (303539 saved, 30.53% reduction), 215 domains,
4 unique core snapshots. Logical SHA-256
da0207ff3bb5ff0053e9a22a3ce4a6ce08cb8e92029fe1193e7e30076e59dcf3.
This is serialized JSON size, not Git pack/disk/latency savings.

Central reader expands schema 3 to logical schema 1/2, rejects invalid
schema/duplicate JSON/hash/reference data, bounds input. Git State reads
retain regular-file and historical-loss checks. VPN planning and promotion
snapshot inherit the same reader; parking inventory uses it directly.
Receipt and promotion row hashes continue to be computed on logical
objects with the existing algorithm. No change to existing write format.

Offline conversion:
python3 tools/domain_verification_codec.py legacy.json --compact --output compact.json
python3 tools/domain_verification_codec.py compact.json --expand --output restored.json

Outputs must not exist; source is not modified. Exact logical round-trip
and promotion digest checked; expansion returns canonical pretty legacy JSON
(not original arbitrary whitespace). Tests cover real Git read, blocked
writes, offline conversion, no overwrite, and row digest equality.
The historical CI also compares full logical State and promotion digest.

State prepare/push and promotion apply/state_commit explicitly refuse a
schema-3 parent until combined migration integration. Existing production
writers cannot silently downgrade schema 3. This is intentional; do not
put a compact state on the production ref yet. R4 journal separately reads
target_state with json.loads(blob(...)); adapt and strengthen its validation
during combined integration. Other historical/external readers may exist;
CI inventories tracked active code references. Old main cannot read v3.
A reviewed migration requires all readers and writers deployed first,
atomic/lease-guarded migration, verified exact logical equality and a
rollback path compatible with earlier code. No production migration, ref
mutation, dispatch or live VPN in this PR.
