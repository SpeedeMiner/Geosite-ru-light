# R10.9 — fault injection and readiness review

Parent #113 cb69f1354638f96a14072076c54eb17f112a26a9: all four CI
passed (build 48307742161, parking 48307742037, watchdog 48307741985,
source-lock 48307742047). Live VPN, recovery and publish were skipped.
Main, State and release remain the unchanged production refs.
Latest scheduled main run 48268629337 succeeded; this predates integration.

## Additional fault cases

Existing publisher spot-checks five CDN files; a successful spot check
does not ensure all 38 distributed files converged. During authorized
active transaction recovery only, the independent distribution verifier
now sends one bounded, best-effort cache purge for each initially failed
CDN URL in the sealed inventory. Exact repo/path/digest validation,
maximum eight parallel requests, no redirects, no release asset purges.
Continue original bounded retry schedule and require all 43 release and
38 CDN hashes; purge success itself confers no delivery credit.
No purge in ordinary read-only verification or completed receipt recheck.
Three offline tests: selective purge and re-download, wrong URL/digest
or duplicate refusal, successful purge with stale bytes remains failure.

Real local bare Git receive-pack with receive.advertiseAtomic=false
exercises activation, application and completion. Two additional tests:
no partial journal creation, unchanged refs and retained ACTIVE on
unsupported atomic operations, successful retry after capability
restored. Existing hook rejection, corrupt bundle, stale refs,
receipt mismatch and interrupted publication tests are retained.
No sequential fallback or weakening of required proof.

## Rollout status

| Criterion | Result at this PR creation |
|---|---|
| Integrated R1–R9 regression suite | #113 passed |
| Ten paired exact warm-input measurements | #112 passed, p50 28.338 -> 18.117s (36.07% reduction) |
| Permanent report of raw benchmark samples | committed in #113 |
| Exact State/main transition reconstruction | #113 passed |
| Additional no-atomic and CDN fault cases | new CI pending |
| Actual GitHub atomic capability, permissions and branch protections | not exercised |
| Actual interrupted GitHub release/CDN writes and recovery | not exercised |
| Live VPN performance and full scheduled wall time | not measured |
| State schema 3 migration | intentionally disabled |
| Corrupt/conflicting active transaction and unverified starter assets | fail closed; unresolved operational cases |
| Autonomous source ingestion and publication | existing scheduled policy retained |
| Configured Auto-Promotion repository variable | API unavailable during this review |

The fault tests use actual local Git transport but mocked GitHub/CDN
network calls. They do NOT establish that GitHub production refs can
be updated atomically or that every real external failure recovers.
External edits may race non-atomic REST writes; no claims of distributed
atomicity. No live dispatch, production changes, write-enabled PR jobs
or temporary remote test refs created. A rollout decision requires
separate controlled remote capability and delivery tests or explicit
acceptance of that residual risk. Do not merge the overlapping historical
drafts individually. No new human approvals for normal production cycles.


## R10.9 follow-up: expiry evidence acquisition

PR #114 attempt 1 parking follow-up failed on xn--90aifd0az.shop; attempt 2
(run 48309347270) passed. In attempt 2 the apex HTTPS probe attempted
2a00:f940:4::10, curl exit 7, zero body bytes; www had no resolved IP.
Independent RDAP returned HTTP 200 registered. The existing expired_ru
pattern already matches the supplied Russian expiry notice; the page
was not retrieved by the runner. Add targeted bounded TCP IPv4 lookup
fallback only in reviewed expiry follow-up, and separate plain-HTTP
diagnostic evidence for registrar parking signals, no HTTP redirects,
no TLS bypass, no changes to registry confirmation or retirement policy.
Tests cover exact supplied notice, encoding, fallback and HTTP isolation.
New CI pending; production remote recovery proof still outstanding.

### Live expiry follow-up, 2026-12-09
Run 48311449697: full audit passed (8 tests), build, source-lock and
watchdog passed. Independent registry follow-up failed on transient RDAP.
The new HTTP diagnostics successfully retrieved the exact REG.RU expiry
notice from apex 194.67.71.111 (HTTP 200, 10707 bytes) and www
194.67.71.27 (HTTP 200, 10815 bytes); both expired_ru / EXPIRED_SIGNAL.
Strict HTTPS failed on both. Prior run 48309347270 attempt 2 confirmed
registered via https://rdap.gmoregistry.net/rdap/domain/xn--90aifd0az.shop.
The domain and its U-label are already in main's reviewed retirement
registry; this follow-up does not alter exclusion policy. Add bounded
RDAP retry (0, 2, 5 s delays), preserving every attempt and the strict
registered-only gate. No fallback from page text to registry status.

### Remote fault results and recovery-only retry
Run 48312712804: real GitHub atomic create, stale-lease rejection with
no partial update, retry and cleanup passed using isolated scratch refs.
Run 48313078297: real unpublished draft release 41/43 -> 43/43, repeat
43/43; mutable jsDelivr scratch branch remained 37/38 after 8 attempts
over 555 seconds and one targeted purge request. The draft and scratch
branch were removed. No production mutation or full production proof.
jsDelivr documents 12-hour branch caching and purge restrictions:
https://github.com/jsdelivr/jsdelivr#caching
Do not weaken the 43+38 gate or count immutable URLs as proof of the
mutable endpoint. On exact origin recovery (verified assets, raw tree,
tag and matching source/DAT notes), skip the redundant publisher and
re-run independent delivery verification; ACTIVE still survives any
failure. Partial origin continues through the existing publisher and
requires a fresh exact origin check before completion. Tests cover
metadata and raw-baseline mismatch, CDN-only retry and repair recheck.
PR #114 5d066963 CI: all four passed; new code pending CI.

### R10.9 CI artifact visibility and current delivery baseline
At b5c72f7, build passed 325 Python tests in 47.953 s and DAT/SRS/MRS
validation; parking, watchdog and source lock passed. Workflow 48315408531
failed only in weekly-vpn-kit, immediately after artifact 16291598843 was
uploaded: download action reported no artifacts for that ID. Subsequent
run artifacts API listed the exact ID, nonexpired, 12945178 bytes,
SHA-256 207541b292d4037d5ac115dd9c115501dd5a4296c3d8e9a665a438be1806bce3.
Likely transient visibility, not proven platform root cause. PR round-trip
now selects the upload action's exact artifact ID, retries at 5 and 15 s
after clearing partial extraction, fails on final download failure and
still verifies the original sealed toolkit before any execution. No change
to live VPN or production publication rules.
Read-only baseline 48315535741: 157/157 current downloads matched
release metadata (43 Release, 38 pinned Raw, 38 pinned CDN, 38 floating
CDN); release 397106518, raw 32ee1093eb5e009cbd707786c5285c3785133cb4,
tag e281cb8529f845fec6aeb9e698ae310038610b68, stable snapshot.
The actual stale floating CDN experiment remains failed (37/38);
no claim of forced convergence or full remote journal replay.

### R10.9 remote journal replay and artifact layout
Run 48317054555 passed all six stages using actual isolated GitHub refs:
atomic journal/ACTIVE creation, clean repository restore of all 43 assets
and seal, atomic main/state apply, retained ACTIVE with simulated 37/38
CDN, atomic completion and idempotent acknowledgement with simulated
38/38, and cleanup. GitHub API independently confirmed no remaining
refs under refs/heads/r10-9-journal-. This is real remote journal transport,
not real end-to-end release delivery or production branch permissions.
At a17023a, parking/watchdog/source-lock/build job passed; workflow
48316661801 failed only in toolkit verification. Exact artifact
16292111225 initially unavailable; second attempt succeeded after 5 s,
with matching ZIP SHA256 0071d259a80b261b9d38688677b635d69f49fea8ad58ea49868e908d995d6790.
The pinned download action extracted ID-selected artifact into a named
subdirectory, whereas sealed toolkit verifier expects the root. Set
merge-multiple: true on all three exact-ID downloads (one artifact only).
Original manifest/contents verification remains mandatory; no production
VPN or publishing changes. New CI pending.

### R10.9 confirmed cache limitation and independent expiry evidence
Run 48318465723: real purge HTTP 200, status finished, throttled false,
CF/FY true. Raw pinned and CDN pinned returned new bytes; mutable branch
still returned old bytes after purge including MISS/MISS responses and
105 s of observation. Cache-Control max-age=604800, s-maxage=43200.
Scratch ref removed. No forced-convergence claim, no relaxation of 81
download completion proof; recovery can retry exact origin without rewrite.
At 9a92e33, build including VPN kit, watchdog and source-lock passed.
Parking run 48318272400 failed again on three inconclusive RDAP calls
for xn--90aifd0az.shop despite both HTTP expiry notices and expired NS.
For two already reviewed IDNs only, permit an explicitly different
independent evidence path: two distinct parent TLD nameserver referrals
from distinct IPs to exactly the registrar expiry NS set, plus actual
expiry notices on apex and www, no live responses, and only inconclusive
RDAP (never absent). Record separately from RDAP; no claim of current
registry registration status, no changes to automatic exclusion or
non-registration logic. New regression test rejects conflicts, absence,
one referral, missing notice and live responses. New CI pending.
