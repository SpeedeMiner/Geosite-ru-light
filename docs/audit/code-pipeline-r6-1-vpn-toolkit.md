# R6.1 — same-run VPN toolkit

Baseline: 2026-12-08 run 48030688359, four shards; repeated complete preparation
26/54/36/47 seconds (163 runner-seconds including apt, Python and compilation).
This is NOT the cost of Go compilation alone.

One read-only weekly-vpn-kit job builds the pinned inventory and uTLS binaries
and derives inventory.tsv once, in parallel with corporate discovery. The
normal shards still have separate runners, pinned checkouts, apt/venv setup,
adapter tests, GeoIP checksum checks and the original VPN admission, canaries,
timeouts and evidence rules. The kit never opens VPN sessions. It retains the
original Go build flags, Go 1.26.10 and Ubuntu 24.04 x64. It uploads only the
three generated files and canonical manifest (2-day retention). No credentials
or observations are copied. Each shard independently checks the manifest digest
via job output, run/attempt/event/SHA, pinned revisions, actual GeoIP bytes and
all file hashes before executable permissions and sudo. No fallback to an older
run or attempt. Full run required if retry would mix attempts.

Ordinary PRs touching toolkit/probe/workflow paths exercise the actual compile
and artifact round-trip, without starting VPN. No production merge or dispatch.
The toolkit failure is included in scheduled alerts, and measurement requires
successful toolkit and plan. This is a proposed optimization, not an independent
signature against a malicious writer with the same permissions. A separate job
adds scheduling/artifact overhead; benchmark full DAG before claiming savings.
A kit may be prepared unnecessarily when discovery yields no targets.
The repeated apt/Python setup is deliberately left unchanged. Reconcile with
R1 mode/concurrency and R3 evidence contract before deployment; never combine
VPN namespaces into one runner or modify Geoip-ru-server. Remaining R0 external
adapter ASN disagreement and deadline issues need review before live changes.
