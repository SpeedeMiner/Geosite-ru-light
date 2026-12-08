# Pipeline modernization — staged implementation

> **Исторический журнал этапов внедрения.** Daily contract реализован; приведённые ниже proposed/weekly/pre-merge условия относятся к соответствующим этапам. Текущие guards после PR68–70, включая запрет schedule promotion без успешного quarantine, и применённый apply описаны в [архитектуре](architecture.md), [Auto-Promotion](auto-promotion.md), [паспорте](project-passport.md). Не использовать старые инструкции как runbook.


**Current cadence:** daily UTC after this change is merged. The earlier weekly stages below are historical; the daily contract at the end supersedes their intervals and limits.

Scope: preserve all 18 categories, names, rolling tag and CDN branch. Do not
probe inside compacted roots, add KZ/BY, change RU-BLOCKED, or generate client
profiles. No changes to Geoip-ru-server.

## Stage 1
Golden assertions (39 positive + 35 negative) run against parsed DAT and the
actual decompiled RU SRS/MRS. Existing complete round-trip checks remain.
Post-publish verifies all 43 release assets and all 38 CDN files using the
sealed build manifest, not a manifest downloaded from the mutable CDN.
Delivery mismatch fails the post-publish job; no blind rollback. Scheduled
failures create/update an issue. Normal semantic review skips are not failures.

## Stage 2a — bounded UNKNOWN rotation

Scheduled runs select one of nine stable partitions of the 327-name archived
snapshot (36–37 names per Monday; existing 20-host matrix shards). Use the
run creation date so a rerun does not advance the partition. Preserve published
exact/suffix types; report names no longer explicitly present. Reject compacted
roots. This is observation-only; no failure counter or auto-deletion is enabled.

## Stage 3a — corporate upstream snapshot

Resolve the highest published rolling client version >=41 through GitHub tag
refs. Verify both corporate assets against the same release metadata (ID, size,
SHA-256), re-read metadata after downloading, validate schemas, and retain an
upstream receipt. No hard-coded v41 asset checksums and no changes to GeoIP.
This remains review-only; CT expansion is not implemented.

## Later stages — proposed acceptance policy, not implemented here
* uTLS Chrome and HTTP/2 with verified hostname, CA validation, bounded
  redirects and no fallback to insecure TLS; compare two distinct verified
  RU ASNs. Record protocol, DNS, response fingerprints, location, run/attempt.
* Require two complete RU-ASN observations in each of two consecutive cycles,
  no known block/challenge/parking/redirect to error, valid DNS/TLS and a
  documented routing reason. INFRA_EXPECTED requires positive service
  identity and expected endpoint behavior, not merely a certificate or 403.
  Foreign legal ownership alone is not a negative decision.
* Rotate 40 of the archived UNKNOWN names per weekly cycle (stable cursor).
  Three consecutive complete failures through two ASNs plus authoritative
  non-registration at the registrable-domain level, independent registry
  RDAP/WHOIS and parent DNS evidence; no deletion from timeout or partial run.
  Recheck the existing coverage gate before any reviewed exclusion.
* CT and SAN are discovery evidence only. Query bounded known seed names and
  validated corporate ASN metadata; avoid broad unbounded IP sweeps.
  Verify GeoIP source release identity, digest and schema together; record
  the exact upstream version and provenance before using evidence.
* Promotion: exact hosts only by default. Five verified siblings may produce
  a suffix proposal, never automatic wildcard expansion based on count alone.
  Store auditable observations and deterministic decision receipts; verify
  them in an isolated read-only gate before a trusted write job updates the
  local list and approved manifest, then rebuild and verify the release.
  Keep all ambiguous, geo/WAF blocked and inconsistent cases in quarantine.
* DigneZzZ: compare effective coverage and protected categories with and
  without the source for current locked AND fresh inputs before changing its
  mandatory status. Historical zero unique contribution is not sufficient.

No production publication or policy change is authorized by this Stage 1 PR
until CI is green and it is merged through the ordinary process.

## Stage 1 pre-merge hardening

- Delivery uses independent per-channel retry schedules. CDN attempts start
  at offsets 0, 15, 45, 105, 195, 315, 435 and 555 seconds (9m15s).
  Already verified assets are not retried. Both channels use the original
  sealed manifest and bounded 15-second requests; the job has 15 minutes.
- The post-publish job requires successful build and publish on main, never PR.
- The schedule alert is failure-only (not skipped/review-pending), with
  issues: write. No alert is emitted for normal semantic review by itself.
- The VPN shard limit remains 20, below the pinned 24-worker batch capacity.
  A runner-side check rejects oversize/empty shards. Preparation is capped
  at 8 minutes, measurement at 10 (inner timeout 8), job at 25. A 193-host
  scenario (85 delta + 71 held + 37 UNKNOWN) produces 10 shards, 3 waves at
  max-parallel 4. Live VPN availability is not guaranteed by these bounds.
- Corporate metadata requests use GITHUB_TOKEN or GH_TOKEN, only for the
  fixed API host without redirects; assets remain anonymous. Token is
  passed on stdin to curl, never in the URL, argv or receipts.

## Stage 2 — probe and quarantine (PR #54)

- The verified OpenVPN adapter still admits independent RU ASNs; the new Go
  CLI is called with the captured TUN device, binds DNS and TCP sockets, uses
  system namespace DNS, Chrome uTLS, strict public trust, HTTP/2 or HTTP/1.1.
  No HTTP/HTTPS proxy, TLS bypass, non-public IPs, or off-scope redirects.
  Body sample 32 KiB per hop; up to four HTTPS hops within one registrable
  domain, no compacted root probes. A cross-domain redirect is ambiguous.
- Classification is fail-closed. 403/404 or certificate match alone do not
  confer service identity. Protocol-specific evidence or structured API
  error with CORE prefix is needed. Explicit block/parking signals override.
  Old aggregate report status is retained; new verdicts carry per-ASN evidence.
- A complete trusted main schedule can update only the JSON in
  `automation/domain-verification-state`; the initial schema is in main.
  State branch is append-only/fast-forward, read as data, checked for bot
  provenance and state-only diff. No writes to main, local rules, approval
  manifest, or unregistered list. PR and manual runs cannot persist state.
- A second consecutive successful cycle marks an external candidate for
  review (not approval). UNKNOWN rotation uses a 63-day expected interval;
  three consecutive complete failed cycles trigger registry-level checks.
  Missed cycles, changed cohort/type, conflicting ASN verdicts, or geo/WAF
  blocks break the streak. Reruns of a week are idempotent.
- Non-registration requires two distinct authoritative parent NS/IPs with
  AA NXDOMAIN and matching parent SOA, plus IANA-bootstrap RDAP 404 with
  RDAP errorCode 404, or explicit registry WHOIS negative where no RDAP
  bootstrap exists. Inconclusive results remain quarantined. Registry
  lookup uses ICANN PSL, not private hosting suffixes. Weekly evidence
  report is uploaded and summarized; no automated removal.

### Verification hardening

- Distinguish a resolver's generic no-answer from wire-confirmed NXDOMAIN
  using only namespace-configured nameservers, still bound to the verified
  interface. DNS absence alone never establishes registry absence.
- Pin newer Go networking dependencies compatible with Go 1.26; cap HTTP/1
  response reads as well as HTTP/2 headers/body. Encoded uninspected bodies
  and generic 200 JSON error objects are ambiguous, not positive evidence.
- Registry subprocesses have a 45-second wall-clock cap and no GitHub tokens.
  Real local Git test proves state-only fast-forward, unchanged main, and
  same-week rerun idempotence.
- Optional same-repository PR label `vpn-live-test` permits a bounded four-host
  live pilot on one shard with read-only token. It cannot persist state or
  publish. Scheduled plans are never truncated. A live network pilot may
  fail due to unavailable independent VPN exits; unit tests remain separate.

- Registration is queued for all cohorts after three complete failure cycles;
  at most 40 checks per scheduled update, published UNKNOWN first. Deferred
  checks persist in the state, and same-week reruns do not drain the queue.
  For an external candidate the exclusion-ready marker is review evidence
  about a candidate, not authority to delete a published rule.
- Preserve the old aggregate status and expose `legacy_verdict` (including
  INFRASTRUCTURE). Empty service responses require a service-shaped host,
  service content type and a CORE prefix, or explicit protocol identity.

### Stage 2 pre-merge safeguards

- Scheduled failure alerts include quarantine job outcome; skipped jobs and
  successful no-op writes are not failures.
- State writes remain deliberately schedule-only on main, with report event,
  run ID, attempt and SHA checked. Manual dispatch and PRs are read-only.
  No remote branch: use the current main as the parent; absent seed file
  initializes an empty schema. Never silently reset lost historical state.
  The build push trigger is restricted to main.
- Registry HTTP and WHOIS have a seven-second hard request deadline;
  DNS uses 2s resolver timeout/4s lifetime and 3s direct query limits.
  Each domain subprocess has 45s hard deadline; total registration budget
  360s, four workers in waves, admitting a wave only with >=47s remaining.
  Preserve all completed observations and keep unscheduled tail pending.
  Prepare step 10min, push 5min, job 20min. Tests include an actual missing
  branch and missing seed, same-week idempotence, and mocked budget expiry.

## Stage 3 pre-merge audit (2026-12-05)

- Live PR pilot 47527064870: 27 candidates queued, 4/4 measured on two independent verified RU ASNs (12389, 8416), zero skipped/integrity errors, namespace cleanup_failed=0 and host firewall restored. Pilot is not a full measurement of all 27.
- Repository variable `AUTOPROMOTION_MODE`: only the exact value `apply` opts in on trusted main schedule/manual dispatch with evidence gate. Missing, empty, or any other value is dry-run. PRs never write regardless of the variable; manual input cannot bypass emergency pause. Schedule with no quarantine result can reconcile only, not apply.
- **GITHUB_TOKEN push recursion trap:** the same auto-promotion job now seals the exact 43-file validated DAT/SRS/MRS bundle before changing refs; after successful main and state pushes it invokes the existing rolling publisher with the new main SHA, then verifies all 43 Release + 38 CDN downloads against the sealed manifest. No dependency on an on:push event or separate token. Failure is fatal and the bundle/report remain artifacts; manual workflow_dispatch with promotion_publish_only=true is the recovery lane after verifying state/main alignment. No automatic rollback. Numbered releases are never touched by auto-promotion.
- Reconcile every existing main receipt against terminal state rows and its introducing commit before candidate selection, including empty plans and newer state tips. Any partial transaction fails the job, triggering schedule-alert. Normal dry-run/no-op and successful cap review do not fail. An actual failure to create the cap review is an operational failure, not a successful safety cap.
- CT errors (429/502/503/network/deadline/malformed JSON) are per-seed warnings with bounded 10s query and six queries total; retain independently verified seed/SAN results, rank CT-only below SAN and record warnings in status, report and summary. No retries that could consume the build budget.
- Historical internal/ruunregistered/domains.go restored byte-for-byte; separate empty typed Full-loss registry in full_losses.go. No routing rules changed by this PR; state JSON is removed from main, initialized only on bot-owned state branch.

## Full weekly manual rehearsal

Explicit `workflow_dispatch` input `full_weekly_run=true` on main runs live sources, corporate audit, full VPN matrix, state-only persistence, weekly review, gated rolling delivery and failure alerts. Mutually exclusive with promotion_publish_only. Auto-promotion forced dry-run even if the repository variable says apply. The rehearsal never publishes a changed DAT; normal schedule policy remains unchanged. Ordinary manual dispatch remains locked. Actual event and manual mode are retained in evidence; never spoof GITHUB_EVENT_NAME. Initial Dec 5–6 rehearsal uses Dec 7 slot 0 and marks early observations, which the real Monday run can replace without double credit; early receipts cannot authorize promotion. Later manual runs use current UTC week. State branch push never triggers main. The dated launch workflow is a one-time dispatch restricted to the exact pre-merge main SHA and first run attempt; it can be removed after use.

First live dispatch [47531139341](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47531139341) fetched all ten external sources fresh, then exposed test environment contamination: job-wide GEOSITE_ROLLING_ONLY bypassed the numbered-recovery test. Scope the flag to the actual publisher, sanitize fixture environment, add explicit manual rolling-only and equal/different-DAT gate tests, and skip dependent planning/audit when the build prerequisite failed. Re-arm the dated one-shot launcher only for the corrective merge; no rule files changed.


## Daily full pipeline (proposed change)

Schedule: `0 0 * * *` (00:00 UTC / 05:00 UTC+5). The existing
`full_weekly_run` dispatch input remains the compatible name for a manual
full daily run on main, always dry-run for promotion. Ordinary dispatch and
read-only PR pilots retain their existing isolation. The global concurrency
group remains serialized; do not cancel an in-progress publication.

* Cycle identity is the UTC run-creation date (`cycle_key`). Daily receipts
  contain the actual UTC observation time. No second credit on the same UTC
  day; a newer observation replaces the current day's evidence using a
  bounded snapshot of the preceding credited cycle. A new credited day
  requires >=20 hours since the preceding credited observation. Two
  consecutive days plus all existing independent proof and DIRECT reasons
  are required for exact additions. Conflicts and missed cycles reset
  streaks.
* State readers accept schema 1 and 2, with `last_week_key` fallback.
  The actual pre-change branch contains 146 schema-1 rows keyed 2026-12-07;
  the collected evidence report is schema 2. Untouched rows stay intact.
  When first observed daily, the complete old row is retained as
  `legacy_weekly` and daily credit starts afresh; early weekly rehearsal
  receipts cannot authorize daily promotion. No state branch is changed by
  this PR. Applied terminal rows are never replaced.
* Archived UNKNOWN uses the same sorted 327-name partition membership:
  nine groups of 36–37, one daily, no probes under compacted roots. Three
  consecutive failures span only 18 days between first and third;
  conservatively require a fourth 9-day confirmation and at least 27
  elapsed days before registry verification/exclusion. DNS/RDAP/WHOIS
  proof requirements and manual-only parking/HTTP-only policy unchanged.
  Registry budget remains 40 names / 360 seconds / 4 workers, no second
  drain on the same UTC day.
* Maximum 40 non-archive measurements (delta, hold and corporate combined)
  plus up to 40 archived names, max 80 targets / four 20-host shards, at
  most four parallel jobs. Up to 20 slots prioritize yesterday's first
  success, the remainder oldest/unmeasured; omitted current delta/hold
  remain in base-plan metadata and are recomputed on subsequent runs,
  corporate candidates remain in the durable bounded research queue.
  No silent approval of deferred candidates. Daily SAN collection is
  unchanged. CT exact verified eligible seed names are deterministically
  hash-sorted into seven balanced weekday shards of the configured list;
  each seed is eligible on one weekday, <=6 requests and <=22 seconds
  additional CT time, no retries for 429/502/503/timeouts. SAN survives
  unavailable CT. The corporate job stays capped at 8 minutes.
* Existing report branch and Draft PR identity retained. An identical
  semantic report reuses the prior commit even after unrelated main
  changes and does not update the PR body/run link. Actual changes update
  the same bot-owned draft; human edits fail closed. Scheduled failures
  or cancellations trigger a single incident issue lane; normal review,
  no-op dry-run and successful safety-cap review are not errors.
* Auto-promotion uses daily receipts and reconciles legacy and daily
  transaction receipts before planning. 50/20 cap includes already
  committed operations in the same cycle. Failed evidence pipeline never
  authorizes apply. `AUTOPROMOTION_MODE` remains dry-run; no protected
  routing data, TLS policy, canary or GeoIP repository changes.

### Final pre-merge hardening

A completed daily measurement seals non-archive candidate membership in the
state JSON (maximum 40). Same-day manual reruns can refresh evidence for that
set, not advance another 40 names; a new UTC day releases the selection.
Failed/incomplete measurements never write state, and retry attempts still have
the per-run cap. Archive membership is excluded from other discovery lanes
even on days when that archive partition is not selected.
The dedicated same-repository daily PR audit runs the real bounded 9-day
rotation and candidate planner using the read-only validated state snapshot.
It measures the full daily batch budget, never impersonates a scheduled event,
and cannot write state, update review drafts or publish.
