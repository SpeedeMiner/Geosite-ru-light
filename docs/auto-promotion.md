# Auto-Promotion и Quarantine — действующая политика

[Действующий workflow](../.github/workflows/blank.yml), [apply code](../tools/geosite-delta/auto_promotion_cli.go), [parking policy](../tools/geosite-delta/auto_promotion_parking.go), [carryover](../tools/geosite-delta/auto_promotion_carryover.go), [persistence](../tools/geosite-delta/state_persist_cli.go), [transaction journal](../internal/journal/journal_orchestrator.go). История первоначального rollout: [stage3-auto-promotion](stage3-auto-promotion.md). Все сроки UTC.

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

Для exclusion только published UNKNOWN archive, 4 согласованных failure receipts с шагом 9 дней и >=27 elapsed days, актуальный cycle и registry proof. Registry: ICANN registrable root, >=2 authoritative parent NS и IP с AA+SOA+NXDOMAIN, затем RDAP HTTPS 404 либо явная registry WHOIS absence только при no RDAP bootstrap. Timeout/error/inconclusive не absence. Проверка root == host, exact typed rule, no descendants/covering parent/golden/protected conflicts. Generic failures, WAF, таймауты и TLS-ошибки не разрешают удаление; подтверждённые заглушки парковки и закрытых сервисов обрабатываются по 7-состоянийной политике ниже под управлением `vars.AUTOPARKING_MODE`. Registration due max40, 4 workers, 360s total, 45s subprocess, reserve 2s, once per daily cycle; archive priority. Candidate negative observations могут запросить registry после 3, но это не автоматическое исключение.

## Быстрое удаление парковок и закрытых сервисов (этапы 2 и 4)

Действует 7-состоянийная политика ([auto_promotion_parking.go](../tools/geosite-delta/auto_promotion_parking.go)):

1. Подтверждённая заглушка истечения срока (`confirmed_expiration`) — 1 подтверждённый цикл.
2. Подтверждённое закрытие сервиса (`UNKNOWN` / `confirmed_service_closed`) — 1 подтверждённый цикл.
3. Обычная парковка (`PARKED`) — 3 подтверждённых цикла.
4. Продажа / редиректы — дополнительная проверка (не 1-цикловое удаление).
5. `NXDOMAIN` — проверка регистрации (authoritative DNS / RDAP).
6. WAF / таймаут / TLS-ошибка — повтор (никогда не удаляется сразу).
7. Восстановившийся домен — автовозврат (2 положительных цикла и пересечение DIRECT reasons).

4 обязательных предохранителя для 1-циклового удаления:
1. `>= 2` различных проверенных RU ASN.
2. Актуальная проверка DNS и RDAP scope (`parking_scope`).
3. Подтверждённая принадлежность заглушки домену.
4. Защита активных дочерних сервисов (`parkingHasActiveChild`).

Защита от повторного импорта ранее удалённых доменов: `import-candidates --retired data/retired-domains.json` блокирует повторное добавление выведенных доменов, допуская импорт только при `status == "restored"`.

## Modes, caps, transaction

Режимы управляются через GitHub Repository Variables (`vars.AUTOPROMOTION_MODE` и `vars.AUTOPARKING_MODE`). Exact variable `vars.AUTOPROMOTION_MODE=apply` + trusted main schedule/dispatch + evidence_ready разрешает apply; остальные значения — `dry-run`. Если `vars.AUTOPARKING_MODE` не задана, она наследует `apply`/`shadow` от `vars.AUTOPROMOTION_MODE`. Full manual forced dry-run, PR/push без write job. Ordinary manual current UTC logical schema 2 (в том числе storage schema 3): existing trusted tip, canonical daily_plan.cycle_key==today, row dates not future и last_checked_at UTC date agrees. No override old day; validation before planning/writes. Daily schedule/full и ordinary manual используют актуальные [guards](architecture.md): build и publication-check success; schedule/full — plan/reserve/kit/collect/quarantine success, measure success либо verified partial failure; ordinary — все шесть VPN jobs skipped. `full_weekly_run` — историческое имя полного daily manual, не недельное расписание. Explicit recovery не запускает новую promotion.

Cap 50 additions / 20 exclusions **суммарно за UTC cycle**, включая previous committed receipts. Превышение суточного лимита не отбрасывает решения и не роняет цикл: `autoPromoApplyDailyCap` ([auto_promotion_carryover.go](../tools/geosite-delta/auto_promotion_carryover.go)) детерминированно отбирает элементы в пределах лимита (с приоритетом recovery), записывает остаток в `carried_over` и `holds` (`carried_over_daily_cap`), а строки в State остаются готовыми к переносу на следующий цикл до **7 UTC-суток** (`autoPromoCarryoverMaxDays = 7`). No eligible — no writes. Reconcile всех main receipts до plan, даже no-op; terminal statuses и introducing main commit должны совпадать. Missing partial commit reconciliation blocks.

1. Detached worktree, locked inputs, edit only authorized paths, receipt keyed state tip.
2. Go/uTLS tests (`go test -race ./...` в CI), build, strict release-check + exact promotion-check, DAT/SRS/MRS golden и seal.
3. Prepare immutable journal с exact receipt, refs, DAT/bundle hashes и sealed assets; установить ACTIVE.
4. Validate state row digest и terminal marking; атомарный Git push main/State с exact leases, без sequential fallback.
5. Publish exact sealed rolling bundle, verify 80/80 (43 Release + 37 CDN) и refs, затем completion. GITHUB_TOKEN push не запускает обычный push workflow.

Git main/State apply атомарен, REST release/CDN — нет. Main receipt доказывает validated plan, не delivery. Promotion dry-run не пишет promotion refs (full manual всё равно может записывать research State). При незавершённой delivery ACTIVE сохраняется; schedule сначала запускает `journal-release recover-scheduled --auto-complete`, explicit `recovery_transaction` восстанавливает исходный sealed bundle без новой сборки. [Runbook](operations.md#4-частичная-транзакция), [journal](../internal/journal/journal_orchestrator.go).

## Проверенные события

07.12 [run 47817025970](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47817025970): 3 full, 0 exclusions, [main ac6687b](https://github.com/SpeedeMiner/Geosite-ru-light/commit/ac6687bfbb556def08cd96569cb39cad886406db), receipt, terminal state, 81/81 delivery. Overall failure из-за независимого VPN до P0.2; apply job success. 08.12 [schedule](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48030688359) all jobs success, apply/no-op. Post-P0.2 ordinary manual test coverage есть, production run не подтверждён. [Технический аудит](audit/stage-3-architecture.md).
