# P1.1.2 — Automated Parking Retirement & Recovery

Phase A: shadow evidence only; depends on PR #120 acceptance.
* Strict two-ASN scheduled uTLS evidence; three distinct 9-day published rotation cycles, same registry identity, minimum seven elapsed days.
* Verified direct exact-host HTTPS, strong visible HTML and another non-IP category; no redirects, plaintext, truncated samples, shared IP-only corroboration.
* New State readiness is diagnostic, marked parking_shadow_only. Existing planner does not consume it. Nonqualifying credited cycles reset the streak; same-day reruns do not increment it.
* Remaining: durable exclusion registry/upstream filtering, scope/DNS/RDAP/child safety, atomic apply, recovery scheduling and relevance checks, fault injection and production acceptance.
* Historical parked.go and icq.go unchanged. Do not merge/deploy before full acceptance.

Phase B foundation: empty data/retired-domains.json and strict Python registry model; no build filtering or writes enabled. Full rules and suffix rules have distinct overlap semantics; protected compact roots rejected. Review queue due after 14 days (limit 40). The operation ID is independent of R10.9 transaction identity to avoid self-referential target commit hashes. Journal binding and recovery history remain to be implemented. PR targets main for read-only CI but must not be merged before #120 acceptance.

Phase B filter: registry is embedded in Go at compile time, strict parser rejects duplicate/unknown fields and invalid identities. Full retirement prevents exactly that name and covering suffixes; children may remain. Suffix retirement blocks its subtree and covering suffixes. Static bans retain priority. Empty registry is a no-op. No runtime registry writes yet; current recovery schema still deliberately disabled.

Independent semantic gate and rolling projection now consume the same typed embedded registry. A recorded loss authorizes only its exact typed rule; unreceipted sibling/child losses remain forbidden. Fingerprint receipts now verify registered fingerprint IDs against category/strength. Planner/apply/journal remain shadow until scoped evidence and transaction acceptance.

Phase C shadow planner is integrated into the existing auto-promotion report. It requires fresh three-cycle receipts, an existing explicit full rule, known source attribution, no covering parent, no Golden Set/ledger/protected-category or registry conflict. Suffix retirement is held because child-service scope cannot yet be established. Proposals are separate from transactional exclusions; no apply is authorized.

Exact parking scope now requests a separate authoritative parent-delegation and RDAP-identity result, bounded to 10 roots and unused existing registration budget. Only scheduled current-cycle Full readiness can get a scope receipt. Missing, stale, contradictory, no-bootstrap or failed registration evidence holds the proposal. This check is not an expiry or ownership inference. No production authorization yet.

Phase D core: typed parking_retirement operation in existing exclusion cap and R10.9 exact-transition replay, registry file in the transaction's allowed mutation paths, current source-bound State and scope receipt required, original source bytes checked, no parked names written into ruunregistered. AUTOPARKING_MODE defaults to shadow; validate is isolated dry-run on scheduled main only, apply explicitly rejected pending recovery and fault acceptance. No repository variable is changed. Full-only; no suffix authorization.

Phase E shadow foundation: due retired Full rules are scheduled after 14 days, max 10 within the existing daily 40-candidate budget; second positive check the following day. Current independent two-ASN verified exact-host success and consistent existing RU relevance policy required. Negative/no relevance defers by 14 days. Recovery observations are separate from historical applied rows; no registry recovery write or automatic restoration enabled. Recovery transaction, historical reconciliation and fault acceptance remain.

Dynamic Go matching now uses one shared label-indexed matcher in the build filter and semantic projection/validation. IDN Unicode and ACE variants are matched using the same pinned x/net and x/text versions already used by utls-probe. Registry entries must be canonical ASCII IDNA. Static legacy exclusions unchanged.

Phase E transaction core: Full recovery is a typed parking_recovery promotion; the original exclusion row is retained, with a separate recovery_applied receipt and restored registry history. Independent Go and Python validators bind the recovery event digest. Both old exclusion and new recovery receipts must reconcile. Actual repeat retirement of the same restored host and automatic production activation remain disabled; suffix scope is held. Local bare-Git/isolated replay tests added for retirement→recovery, duplicate application, forged evidence and extra edits. CI acceptance pending.

Recovery evidence is deliberately restricted to actual ALIVE_RU 2xx verified same-host HTTPS, excluding INFRA_EXPECTED/403 and TLS failures. R10.9 exact replay recomputes claimed DIRECT relevance from base commit policy files. Current registry is reconstructed from every committed retirement/recovery receipt; unreceipted registry edits and orphan State histories fail closed. Dependency x/sys v0.50.0 corrected; first full build after dependency correction passed.
