# P1.3 — resilient VPN and scheduler (2026-12-10)

Baseline supplied by the audit: 21.3% VPN-minute loss through all-or-nothing collection; AS12389 share 86.4%. These are baseline measurements, not measured post-change improvements.

## H-1: historical failures

| Run | Failed shard | Artifact | Connection attempts | Failed connect/verify | Healthy RU exits |
|---|---:|---:|---:|---:|---:|
| 47759479739 | 2 | 16033582081 | 6 | 5 | 1/2 |
| 47817025970 | 1 | 16058057339 | 6 | 5 | 1/2 |

Read the small vpn_gate_summary.json from the two shard artifacts, not full logs. The latter reports real_attempt_cap. No proof of spare tunnel time: admission uses bounded remaining time (max 40 s, 4 s deadline reserve); exit receipt MAX_SECONDS=120 is a validation bound, not a tunnel admission budget. No WAVES_PER_TUNNEL in this PR.

## Policy

- Complete strict shards retain evidence; missing shards or a fully verified single exit are omitted, never converted to host verdicts. Any integrity error or zero complete shards rejects the report. --strict-all-shards / VPN_STRICT_ALL_SHARDS=true restore all-or-nothing.
- Candidate membership locks include omitted targets. Pending candidate retries are durable; published UNKNOWN retains original 9-day partition and may retry in a same-day replay or next rotation slot. No fabricated daily credit.
- ASN selection uses pinned BGP origin hints, not actual exit identity; still requires verified distinct exits and canaries. Equal-quality candidates rotate by SHA256(cycle_date|batch_index|group), keeping prefix diversity.
- Archive slice is fixed on original 327-host grid, with removed rules filtered, not repartitioned. Candidate cap 40, overall cap 80. Day-2 up to half; high-value minimum ceil(20%); published monitor/recovery in remaining budget; tail reserve ceil(10%) non-transferable. Priority = sum of recognized reason weights (40 direct traffic, 35 trusted feed, 30 corporate SAN/seed, 25 RU ASN IP) + 10 day-2 + 10 degradation + min(40,10*floor(overdue_days/7)); tie-break tier, due date, negative priority, first-seen, SHA256(host). Parking/recovery continuity has protected ordering within its lane.
- Stable unchanged negative observations back off 3/7/14/30/60 days; temporary 5xx/timeouts 2/4 days. After 3 stable observations unpublished candidates suspend, not terminally evict. A bounded rotating U1/U2 probe must show revival before re-entry; U3 is a published degradation hint only. Archive schedule and promotion evidence remain unchanged.
- Quarantine and promotion consume independently SHA-bound same-run/attempt sealed wheels. Only manual mode with skipped kit permits pinned online dependency install; corrupt/missing kit fails closed.
- Live rollout is not part of this PR. CI and later live comparison must establish measured savings and ASN diversity; do not infer those from synthetic tests.

### Pre-merge review hardening

- Protect the tail before fresh/high-value allocation; no transfer when no eligible tail exists. Omitted targets can use unused candidate slots without gaining DIRECT reasons.
- Clear pending membership only after credited evidence, not merely a complete pair that fails the temporal credit gate; protect outstanding pending rows from unrelated reclassification/registration work.
- Apply verified negative backoff to non-parking published monitors; preserve the original archive and parking receipt cadence. An omitted archive target remains pending for its next eligible fixed-grid slot (or a same-day retry).
- Do not inherit stale feed reasons from omitted membership. Re-evaluate current sources and network proof on the retry.

- Pre-merge branch is allowed to run the existing same-repository read-only full-sized daily VPN rehearsal. It uses locked build inputs and a read-only State snapshot; all quarantine, promotion and publication writes remain restricted to main. Production source freshness and schedule-only retirement lanes are not claimed by this rehearsal.
