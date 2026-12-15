# Auto-Promotion и Quarantine — действующая политика

[Действующий workflow](../.github/workflows/blank.yml), [apply code](../tools/apply_auto_promotion.py), [state code](../tools/domain_verification_state.py), [persistence](../tools/persist_domain_verification.py), [transaction journal](../tools/promotion_transaction_journal.py). История первоначального rollout: [stage3-auto-promotion](stage3-auto-promotion.md). Все сроки UTC.

## State и evidence

State branch automation/domain-verification-state содержит data/domain-verification-state.json. Production storage schema 3 — компактный envelope неизменной логической daily schema 2; legacy schema 1 сохраняется как история, counters без receipts не дают разрешение. Trusted main schedule/full manual, complete uTLS report, provenance run/SHA/attempt, state tip, bot commit metadata и единственный state file diff. Corrupt/missing existing state fail-closed. Same-day update заменяет наблюдение относительно сохранённого baseline, не даёт второй credit. Source/type change, missed interval или contradiction reset; до VPN сохраняются exact plan binding и backlog; daily membership lock отсутствует, UTC credit остаётся ограничен одним наблюдением на хост; при неполном run credit возможен только для проверенных полных shards в разрешённом partial mode, degraded/missing evidence no credit/no reset. Terminal rows сохраняют applied_commit.

```mermaid
flowchart TD
    N["Complete dual-ASN evidence"] --> Q["Quarantined or active"]
    Q -->|Two daily positive cycles, candidate| P["Ready for promotion"]
    Q -->|Archive four negative cycles and registry| R["Ready for unregistered exclusion"]
    P --> G{"Strict plan and validation"}
    R --> G
    G -->|Hold, cap or dry-run| H["No production rule or state write"]
    G -->|Apply authorized| M["Sealed journal and ACTIVE"]
    M --> S["Atomic main/state CAS with exact leases"]
    S --> L["Rolling publish and verify; complete ACTIVE"]
```

Ready — промежуточный статус, не approval. Auto-Promotion rechecks current cycle, verified distinct run IDs and source SHA, >=2 distinct numeric ASNs/public exit IPs, per-ASN digests and consistent verdict, DNS/TLS/public target IP для positives. Два последовательных UTC дня >=20h и непрерывный source/type; UNKNOWN archive positive остаётся active.

## Основания DIRECT и исключения

Обязательно непустое пересечение разрешённых reasons двух positive cycles:

| Reason | Требование |
| --- | --- |
| ru_asn_ip | Verified CORE snapshot, все ASN observations имеют ru_core |
| corporate_san_or_seed | corporate_audit, known seed + TLS_SAN/CT_SAN |
| trusted_external_ru_feed | external_candidate cohort, fresh source evidence |
| direct_traffic_candidate | exact host в документированном traffic list |

Доступность, страна, ASN или положительный verdict по отдельности недостаточны. Уже покрытые, protected conflicts, reject/HOLD, compact или prohibited evidence удерживаются. Добавления только full; suffix proposals manual review. 

Для exclusion только published UNKNOWN archive, 4 согласованных failure receipts с шагом 9 дней и >=27 elapsed days, актуальный cycle и registry proof. Registry: ICANN registrable root, >=2 authoritative parent NS и IP с AA+SOA+NXDOMAIN, затем RDAP HTTPS 404 либо явная registry WHOIS absence только при no RDAP bootstrap. Timeout/error/inconclusive не absence. Проверка root == host, exact typed rule, no descendants/covering parent/golden/protected conflicts. Generic failures или parking не разрешают удаление. Registration due max40, 4 workers, 360s total, 45s subprocess, reserve 2s, once per daily cycle; archive priority. Candidate negative observations могут запросить registry после 3, но это не автоматическое исключение.

## Modes, caps, transaction

Exact variable AUTOPROMOTION_MODE=apply + trusted main schedule/dispatch + evidence_ready. Остальные значения — dry-run. Full manual forced dry-run, PR/push без write job. Ordinary manual current UTC logical schema 2 (в том числе storage schema 3): existing trusted tip, canonical daily_plan.cycle_key==today, row dates not future и last_checked_at UTC date agrees. No override old day; validation before planning/writes. Daily schedule/full и ordinary manual используют актуальные [guards](architecture.md): build и publication-check success; schedule/full — plan/reserve/kit/collect/quarantine success, measure success либо verified partial failure; ordinary — все шесть VPN jobs skipped. `full_weekly_run` — историческое имя полного daily manual, не недельное расписание. Explicit recovery не запускает новую promotion.

Cap 50 additions / 20 exclusions **суммарно за UTC cycle**, включая previous committed receipts. Cap violation no apply, cap review draft; no eligible no writes. Reconcile всех main receipts до plan, даже no-op; terminal statuses и introducing main commit должны совпадать. Missing partial commit reconciliation blocks.

1. Detached worktree, locked inputs, edit only authorized paths, receipt keyed state tip.
2. Python/Go/uTLS tests (P0.1 test env isolated), build, strict release-check + exact promotion-check, DAT/SRS/MRS golden и seal.
3. Prepare immutable journal с exact receipt, refs, DAT/bundle hashes и sealed assets; установить ACTIVE.
4. Validate state row digest и terminal marking; атомарный Git push main/State с exact leases, без sequential fallback.
5. Publish exact sealed rolling bundle, verify 81/81 и refs, затем completion. GITHUB_TOKEN push не запускает обычный push workflow.

Git main/State apply атомарен, REST release/CDN — нет. Main receipt доказывает validated plan, не delivery. Promotion dry-run не пишет promotion refs (full manual всё равно может записывать research State). При незавершённой delivery ACTIVE сохраняется; schedule сначала recovery, explicit `recovery_transaction` восстанавливает исходный sealed bundle без новой сборки. [Runbook](operations.md#4-частичная-транзакция), [journal](../tools/promotion_transaction_journal.py).

## Проверенные события

07.12 [run 47817025970](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47817025970): 3 full, 0 exclusions, [main ac6687b](https://github.com/SpeedeMiner/Geosite-ru-light/commit/ac6687bfbb556def08cd96569cb39cad886406db), receipt, terminal state, 81/81 delivery. Overall failure из-за независимого VPN до P0.2; apply job success. 08.12 [schedule](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48030688359) all jobs success, apply/no-op. Post-P0.2 ordinary manual test coverage есть, production run не подтверждён. [Технический аудит](audit/stage-3-architecture.md).
