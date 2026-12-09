# R10.7 — paired warm-input benchmark and remaining deployment checks

Parent #111 at 65cd6dc109e0e2817bd068f3d70920a795b23b99 passed all four
workflows: build 48303164979, parking 48303164872, watchdog 48303164851,
source-lock proposal 48303164855. These are PR checks, not live recovery
or publication verification.

Compare pinned original main 3aeef354ea9aae7c06753e77b4c286132fc1d096
to actual integrated PR merge checkout. Use separate detached worktrees,
same ten locked sources (verified bytes), v2fly revision/tree hash,
local rule/approval/review/golden files and Go module pins. Bind rolling
reference and verified v11.5 floor, same SHA-verified sing-box/mihomo
archives and extracted binaries. Compile both Go tools once with module
network disabled. Copy input bytes once per worktree; verify hashes again
after tests. No source refresh between samples.

One warm-up pair then ten measured pairs alternating baseline-first and
optimized-first on the same runner. Clear prior outputs every sample.
Time DAT+manifest+filter validation, projection, release-check, SRS,
MRS, locked attribution, and sum of the six measured stages. Use actual
original code vs actual integrated code, including original sequential
attribution and optimized default parallelism/reuse. Record per-pair
times, medians, nearest-rank p95 (maximum at n=10), min/max and p50/p95
ratios. Require exact hashes across all 22 executions, including DAT,
three category outputs, suppression/source reports, projected DAT,
semantic/projection reports, attribution JSON, 18 SRS and 18 MRS plus
both checksum files. Any mismatch or incomplete sample fails CI. Three
offline regression methods cover statistics and equality. JSON report
contains full raw samples and context; no authorization or delivery
claim. Run on same-repo integration/r10-benchmark PR only, not production.
18-minute step timeout within existing 30-minute build job.

Scope: warm locked-input CPU/subprocess work including attribution.
Excludes runner startup, dependency compilation/download, source
network fetch, actual live VPN, registration, publication and recovery.
This is not ten independent runner allocations, cold-cache timings or
end-to-end production p95. Ten observations give a preliminary tail
estimate, not a precise service-level percentile. No measured result
until the actual benchmark completes.

Outstanding before deployment: confirm combined CI and benchmark,
exercise exact GitHub multi-ref atomic capability and recovery fault
cases in an isolated safe target (not production); verify receipt
reconstruction, quantify daily recovery job/VPN toolkit overhead and
compare real runner timings when safely authorized. No automatic
approval requirement for daily source updates. Keep compact writes
disabled pending explicit migration proof; monitor observers are
read-only; report-only PR REST update race and incident resolution
limitations remain. No live dispatch, production merge or ref mutation.
