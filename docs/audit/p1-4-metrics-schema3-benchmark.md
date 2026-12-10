# P1.4: effectiveness metrics, compact storage and replay

## Safety and scope

P1.4 is based on merged P1.3. Metrics are observational, never evidence.
No change to routing policy, protected roots, evidence gates, production
State, release or transaction refs is authorized by this PR.
Default storage is schema 2. After acceptance set repository variable
`GEOSITE_STATE_STORAGE=compact` for both writers, during an idle transaction lane.
Unset it or set `expanded` to roll back on the next logical State change.
A no-op does not rewrite the ref just to change encoding. To expand a copy:

```sh
python tools/domain_verification_codec.py input.json --expand --output output.json
```

Never force-push State to change encoding.

Readers reviewed at the pinned main: persistence's load_state uses read_state;
augment and promotion use load_state; parking audit uses read_state; journal
replay uses read_state for logical snapshots and raw bytes for content hashes.
Test-only raw-format assertions are separate. The acceptance workflow pins
State d5b07001b7179ba5a0e46a1f84a9cd11b25ee425 and main
a649c4b8c72d1238adcc6b1f9db369e32671d46b; verifies raw blob identity,
canonical logical bytes, codec digest, promotion digest and reconciliation.
Run 48487343447 measured 1,173,918 -> 816,972 bytes for 250 domains.
Logical digest ccd7e393b733f437d8b09e600489dcdd69c34b260f0b5326334e9bea725d3fec.

## Report contract

Use exact cycle artifacts:

```sh
python tools/audit_pipeline_metrics.py --state state.json \
  --plan manifest.json --discovery discovery.json --vpn weekly-vpn-report.json \
  --quarantine weekly-quarantine-report.json --promotion auto-promotion.json \
  --actions jobs.json --calibration tests/fixtures/parking-calibration-set.json \
  --cohort cohort.json --reviews reviews.json --coverage coverage.json \
  --as-of 2026-12-10T12:00:00Z --json metrics.json --markdown metrics.md
```

All inputs beyond State are optional. Zero denominator or missing input means
NOT_INSTRUMENTED with null value, never invented estimates. Requests are logical
attempts, not packets or OS-internal retries. CT, RDAP and WHOIS are service
operations; canary is a workload marker excluded from request total to avoid
double counting. VPN sidecar captures attempts before admission, including failed
canaries. Missing or interrupted shards mark aggregate fields unknown. VPN
control-plane/tunnel bootstrap, GitHub and artifact downloads are outside the
domain-verification counter scope. Prescreen counts bounded workers; cache counts
explicit cache reuse, not system DNS cache internals.

First observations use UTC timestamps. Old records retain the earliest available
receipt with quality retained_only, not a fabricated inception date. Deferred
base candidates have bounded pending provenance, pruned after credit. Eligible
new candidates are emitted in each plan's discovery_cohort. Supply a complete
de-duplicated list of these cohorts over the analysis window for longitudinal
metrics, not only successful/promoted hosts. Keep history in artifacts, not State.

| Metric | Denominator / scope |
|---|---|
| Unique discovery yield | distinct eligible names / normalized observations before policy/dedup |
| Useful discovery yield | useful within fixed horizon / mature inception cohort |
| Discovery-to-promotion conversion | applied promotion within horizon / mature inception cohort |
| Time-to-discovery | dated publication to observed discovery; report missing dates |
| Time-to-promotion | observed inception to committed promotion; conditional on events |
| Parking precision | TP/(TP+FP), fixed calibration, Wilson 95%, recall alongside |
| False retirement/promotion rate | false / independently adjudicated applied operations; unresolved disclosed |
| Verification cost | summed verification runner-minutes / verified hosts |
| Useful domains per runner-minute | complete consistent unpublished positive-reason hosts / runner-minutes |
| Requests per verified domain | instrumented logical requests / verified hosts |
| VPN verification yield | complete consistent unpublished positive-reason hosts / planned hosts |
| Cache hit rate | explicit cache hits / lookups |
| Queue age | deferred eligible candidates, p50/p95/max; missing ages shown |
| Repeated work ratio | re-verification of previously credited host in same cycle / completed hosts |
| Automation coverage | automatic terminal outcomes / union of tracked, pending, research, unresolved and manual review hosts |
| Coverage gain | net effective rule coverage change on fixed explicit hostname universe |

Cohort: list of {host, first_seen_at, first_seen_quality, first_source,
published_at?, useful_at?}. Publication and independent usefulness dates must
have evidence. Default horizon 30 days is an analytical choice, not a routing
threshold. Immature cohorts are right-censored; retained-only dates cannot
contribute to inception denominators. Time-to-promotion is conditional on
observed promotion events, not a Kaplan-Meier estimate. Reviews: list of
{operation_id, kind: promotion|retirement, judgment: correct|false|unresolved}.
Do not label a recovery a false retirement without independent adjudication.
Coverage: {hosts:[...],before:{domain:[],domain_suffix:[]},after:{...}}. Supply a
fixed universe, not only new discoveries. Actions jobs input must include all
pages (total_count==len(jobs)), or complete=true for a pre-scoped verified export;
sum started-to-completed time rather than elapsed wall time or billing estimates.
Required next-day confirmation is not repeated work. Incomplete VPN shard reports do not produce full-cycle yield, verification cost or repeated-work estimates. A mature applied promotion with an unknown application time invalidates fixed-horizon conversion rather than being treated as a failure. Existing published monitors and retirement recovery are excluded from the new discovery cohort.

## Contour 1: offline paired replay

Old pinned revision 5045d1b149207f083cb146f4d67e0e6206b356d0 predates P1.3.
New is this PR checkout. This compares combined P1.3 planner/P1.4 storage,
not a speed claim attributable solely to instrumentation. Fixtures are synthetic,
fixed and SHA-256 identified. Saturated-queue and underfilled-backoff scenarios
run separately; waste and UNKNOWN are fixture labels, not new live observations.
Each scenario runs at least five pairs alternating AB/BA, separate Python
subprocesses, with sockets disabled, real planner code and deterministic output
assertions; timing includes interpreter startup. Compare absolute counts as
well as ratios (a reduced plan is not automatically greater throughput).

## Contour 2: controlled network A/B skeleton

`network-plan` takes independently labeled inventory rows
{host,stratum,parked}, hashes selection by seed and stratum, fixes membership and
alternating arm order, caps sample at 80. `network-evaluate` consumes two
same-sample reports per arm, each with sample_sha256, rows of {host,parked}
(bool or null), and operation_counts. Reports include per-round precision/recall,
unclassified counts and pooled descriptive counts, without a pooled Wilson
interval for repeated correlated hosts. External read-only runner must bind both
revisions, time window, exit ASNs, canary, timeouts and budget; never run
quarantine/promotion/publish. No live network A/B results are claimed here.

## Acceptance

Targeted workflow runs codec/State/receipt tests, auto-promotion tests,
persistence, metric edge cases, benchmark reproducibility, both offline
scenarios and real State audit with fixed calibration. Main build and other
required PR checks must pass before merge. The new workflow is PR-only with
read-only permissions and no credential persistence. The existing concurrency
guard explicitly checks this invariant. No production application is performed.

## Scheduled cycle reporting (read-only)

The `pipeline-metrics` job consumes the five exact current-attempt artifacts, the
committed State after quarantine/promotion, and fully paginated Actions jobs.
It runs only for successful production evidence/promotion stages in the existing
serialized daily lane. It does not change release, routing, State or variables.
The report artifact retains metrics and source hashes for 90 days; the job is
non-blocking so observational failure cannot change a production verdict.
Missing external publication dates, longitudinal cohorts, independent reviews
and fixed coverage universes still require separate evidence. A single cycle is
not a complete longitudinal cohort. Partial discovery is not a full discovery yield.
