# P2.1 discovery graph — acceptance, 2026-12-10

Scope: PR #125, branch `feat/p2-1-discovery-graph-and-regional-seeds`. No main, release, promotion State or routing-policy writes.

## First live rehearsal

Head `18d417a683ad2636dded47f580577ee12c80485c`, run [48510015486](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48510015486), build job 149029447678: 492 Python tests, success; build/DAT semantic audit, corporate-audit and VPN toolkit succeeded. Publication guard regression run [48510015394](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48510015394) succeeded. Production publish, quarantine, promotion skipped.

Corporate job [149031291512](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48510015486/job/149031291512): 37/42 HTTPS seeds successful, 43 discovery observations (unique discovered hosts), 54 rows and DNS checks; 189 compact-root names and 1038 covered names filtered; 1 priority research admission with ru_asn_ip, not a routing change. Collection partial. Three actual HTTP 502 responses opened the CT breaker; two remaining queries skipped. Verified live SAN remained available. Discovery artifact ID 16387420805. No successful live incremental CT page or cross-run production restore demonstrated by this run.

## Follow-up corrections (same PR)

- Round-robin start of CT weekday shard, independent of the certificate watermark. Attempt scheduling can advance on provider failure, the failed certificate watermark cannot.
- Bound CT page quota to report capacity; accepted CT rows cannot be silently discarded by candidate ranking. Larger certificates resume within the same entry.
- Correct same-host redirect comparison after a verified redirect.
- DNS-only inventory nodes retain IP/ASN provenance but cannot become traversal roots.
- Restore cursor artifacts only from the same repository, main branch, exact blank.yml workflow ID and schedule/workflow_dispatch event; validate actual graph invariants before preserving the cursor.
- Require corporate audit in this PR (not optional success). Added tests for starvation, report-quota loss and graph artifact checks.

## Regional curated evidence

The following sources identify the regional service; they do not establish routing eligibility or continuous reachability. Exact seeds remain separate from candidate targets.

| Seed | First-party or government evidence |
|---|---|
| belarusbank.by | https://belarusbank.by/ |
| belapb.by | https://belapb.by/ |
| www.prior.by | https://www.prior.by/web |
| www.mts.by | https://www.mts.by/ |
| a1.by | https://a1.by/ |
| www.kufar.by | https://helpcenter.kufar.by/knowledge_base/item/274917 |
| raschet.by | https://raschet.by/ ; https://nalog.gov.by/inspectorates/reference/imns-mogilev-region/clarifications/10168 |
| e-pasluga.by | https://nalog.gov.by/inspectorates/reference/imns-minsk-region/clarifications/33048 |
| kaspi.kz | https://nationalbank.kz/ru/news/sistemy-elektronnyh-deneg-kazahstana |
| halykbank.kz | https://nationalbank.kz/ru/news/sistemy-elektronnyh-deneg-kazahstana |
| forte.kz | https://forte.kz/ru/information |
| www.bcc.kz | https://nationalbank.kz/en/page/reestr-platezhnyh-uslug |
| kcell.kz | https://www.kcell.kz/ru/home |
| beeline.kz | https://beeline.kz/ru/social-beeline |
| telecom.kz | https://ar2025.telecom.kz/ru/1-1-brief-profile-of-the-company.html |
| egov.kz | https://egov.kz/ru |

The first runner had timeouts for belapb.by, www.mts.by and e-pasluga.by; this does not invalidate the official ownership evidence. Retain as seeds and re-observe, without automatic policy changes.

## Remaining acceptance

Latest amended head CI, graph acceptance log and exact semantic coverage must pass before merge. A real successful CT provider response is still unproven, as is cross-run main restore; the provider has no public stable incremental query contract, so processing is incremental locally and network transfer remains bounded full-response. Cursor artifacts expire after 90 days. Shadow CA reason must remain outside reason_set, authorization and mutation paths; 14–30 days of real post-rollout reports required before a separate policy PR. No synthetic eligible production rule or production fault to prove acceptance.
