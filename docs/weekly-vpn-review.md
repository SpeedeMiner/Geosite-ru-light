# Ежедневный VPN evidence pipeline

Действующий daily-контракт; [исторический weekly документ](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/weekly-vpn-review.md). Имена `weekly-*` jobs/artifacts, `weekly_*` scripts и input `full_weekly_run` исторические и сохранены для совместимости. Cron ежедневно `17 1 * * *` (01:17 UTC / 06:17 UTC+5); cycle_key — UTC-дата, а не неделя. VPN evidence не является прямым разрешением маршрутизации.

## План

[vpn_plan.go](../tools/geosite-delta/vpn_plan.go), [vpn_effective_plan.go](../tools/geosite-delta/vpn_effective_plan.go), [vpn_prescreen.go](../internal/vpntunnel/vpn_prescreen.go): 327 archived UNKNOWN, 9 стабильных partitions (36–37 до фильтра), суточной квоты нет. За один запуск — до 8 shards, 20 целей/батч, максимум 4 одновременно (две волны; до 160 целей). `weekly-vpn-reserve` сохраняет backlog и для непустого плана привязку exact run/attempt/SHA/plan digest/parent State перед VPN. Старый `vpn_daily_budget` читается для совместимости, но не ограничивает новые планы; при следующем непустом плане заменяется на `vpn_plan_binding`. Пределы 6 transport attempts и 10 ASN skips на shard, существующие таймауты и проверка UTC сохраняются. Archive rotation, приоритет day-2, fresh и oldest/unmeasured сохранены. Новые цели допустимы в тот же UTC-день; уже зачтённые наблюдения не планируются повторно. Новые незачтённые обычные кандидаты сохраняются до запуска, пропущенные shards остаются в retry backlog с приоритетными повторами (`#295`); special rotation/recovery сохраняют собственную политику. Не проверять под compact roots, уже исключённые/непубликуемые archive names пропускаются по политике. Source run/SHA/attempt, state tip, core receipt и redirect snapshot digest привязаны к плану.

## Автоматический 7-цикловый аудит всей базы RU (этап 1, `#289`, `#291`)

Каждый ежедневный цикл автоматически проверяет `1/7` пригодных явных опубликованных RU-правил ([vpn_prescreen.go](../internal/vpntunnel/vpn_prescreen.go)):

- `PublishedAuditShards = 7` — полный детерминированный обход базы за 7 успешных суточных циклов (`vpnPrescreenShard`).
- Catch-up пропущенных циклов (`vpnPrescreenCatchUpDays`, не более `PublishedAuditShards - 1` дополнительных шардов за запуск).
- Исключение имён, покрытых компактными корнями (`vpnPrescreenRootCovered`).
- Приоритетная проверка новых и изменённых доменов (`Priority` в `PrescreenPlan`) перед плановым шардом.
- Подозрительные домены из prescreen передаются на проверку через RU VPN-выходы (шаг `prepare_state` в `weekly-vpn-quarantine` имеет `timeout-minutes: 10`).

Текущий corporate audit использует проверенный CORE/ASN snapshot, seed HTTPS/TLS SAN, CT и ограниченную DNS discovery. Цель развития — начинать с актуального корпоративного ASN inventory Geoip-ru-server, исследовать ранее непокрытые ASN и сохранять provenance; BY/KZ только в контексте российских корпораций. Самостоятельные BY/KZ discovery и VPN-контуры не планируются. S02–S03 [плана](development-plan.md) реализуют это отдельно. Native CT (`tools/geosite-delta/corporate_ct.go` + `corporate_ct_schedule.go`): weekday seed shard, до 6 CT queries в waves максимум по 2 запроса, детерминированная обработка в порядке keyset, 22s общий scheduler budget, 11s reserve, 8s per-request HTTP timeout, 2 MiB response cap, до 100 names/page и circuit breaker после трёх последовательных ошибок. Discovery и CT полностью реализованы в Go CLI `geosite-delta`. Четыре bounded read-only аудита 2026-12-17/18 подтвердили повторные timeout/budget exhaustion; ограниченная параллельность добавлена без увеличения deadline. Live acceptance новой схемы остаётся pending до нескольких последующих bounded cycles с проверкой cursor/partial safety. [run_corporate_audit.sh](../tools/run_corporate_audit.sh): 210s timeout, 4 workers, seed timeout 3s, 200 candidates, 60 DNS, 25 inventory DNS. Durable queue cap 2000; превышение требует review, не молчаливого расширения. Corporate evidence не даёт прямого импорта.

## VPN admission и границы

| Параметр | Значение |
| --- | --- |
| Exits | 2 различных verified RU ASN и public IPv4, >=2 corroborating sources, no conflict |
| Real attempts | 6 на батч, включая первый degraded failure |
| ASN skips | 10 суммарно already-used/degraded skips |
| Pool | до 16 разных hostname/IP, динамическое разнообразие /16 и /20 |
| Connect / wrapper | 16s / 8m TERM +6s |
| Canary | 5 fixed controls, >=3 healthy до и после |
| Probe | 15s host (12s HTTPS + 3s diagnostic), 6s canary, 20 concurrency |

Pinned research adapter c84fc559, Geoip transport 30e797f, inventory snapshot 7eef1ef; полный SHA в [workflow](../.github/workflows/blank.yml). The [repository-owned namespace wrapper](../tools/weekly_vpn_netns_exec.sh) scopes OpenVPN, veth, forwarding and NAT to a disposable namespace; host OUTPUT policy and default route are not modified. Jobs remain read-only, checkouts pinned and credentials are not persisted. Admission сверяет фактический выходной ASN, не ASN серверного IP. Degraded pre/post отбрасывает весь batch этого exit, не резервирует healthy quota; negative-only complete batch валиден. Если не хватает здоровых выходов — incomplete, не dead.

Controls www.cbr.ru, www.rambler.ru, lenta.ru, www.interfax.ru, www.nalog.gov.ru; strict verified TLS, HTTP 200, contentful, без parking/WAF, разрешённые aliases. [Canary evidence](weekly-vpn-russian-canary.md), [vpn_plan.go](../tools/geosite-delta/vpn_plan.go). The repository-owned wrapper performs bounded TERM-to-KILL cleanup, verifies namespace process exit and removes only resources created by the run. Its stubbed-kernel fault tests cover successful/failed child exits, setup failure, cleanup failure, invalid run identity, signal forwarding and KILL escalation. These offline tests are not a full host firewall/kernel audit or proof of live VPN/CT performance; the VPN gate and runner remain external, hash-pinned inputs.

## uTLS и trust

[Go probe](../tools/utls-probe/): HelloChrome_Auto, TLS >=1.2, HTTP/2 или HTTP/1.1, DNS/TCP SO_BINDTODEVICE. IPv4 first, до 4 public addresses, 3s dial; private/reserved rejected. GET bounded body prefix 32 KiB, header limits, approved cross-domain HTTPS redirects, 4 hops (до 6 при verified redirect), no downgrade/loop/nonstandard ports/userinfo. HEAD HTTP80 — диагностика при подходящем TCP/TLS failure, не замена HTTPS. A/AAAA corroboration NXDOMAIN не является доказательством отсутствия регистрации.

InsecureSkipVerify=true используется с обязательным VerifyConnection: hostname, chain, time, ServerAuth проверяются до HTTP. OS pool first; только UnknownAuthorityError разрешает isolated Russian Trusted Root CA fallback (pinned fingerprint, no global CA installation). Peer intermediates не trust roots. Evidence фиксирует system/russian_trusted_ca. [Trust details](utls-russian-trusted-ca.md). Это не полный Chrome и не гарантия прохождения WAF.

## Collector и классификация

[Collector](../tools/geosite-delta/vpn_collect.go) проверяет partition, host/type/url, run/SHA/attempt, ASN/IP, canary и trust, redirect/core digests, пересчитывает verdict. Для полного отчёта complete=targets, utls_complete=targets, no errors/skipped. При failed matrix разрешён только проверенный partial mode (если `VPN_STRICT_ALL_SHARDS` не true): credit только целиком проверенным shards, не incomplete targets. Integrity errors не допускаются; plan binding/backlog не являются evidence. Два ASN с полностью отрицательными probes — полноценное evidence. По парковкам и закрытым сервисам действует 7-состоянийная политика (подробности и 4 предохранителя — в [auto-promotion.md](auto-promotion.md)): 1 подтверждённый цикл для подтверждённой заглушки истечения срока и закрытия сервиса (`UNKNOWN`), 3 цикла для обычной парковки (`PARKED`), доппроверка для продажи/редиректов, проверка регистрации для `NXDOMAIN`, повтор для WAF/таймаута/TLS, автовозврат для восстановившихся доменов.

| Verdict | Значение |
| --- | --- |
| ALIVE_RU / INFRA_EXPECTED | Возможный положительный цикл при согласии DNS/TLS и reasons |
| UNKNOWN / DEAD | Отрицательный цикл, не разрешение удаления |
| PARKED / HTTP_ONLY / HTTPS_INVALID / HTTPS_DOWNGRADE / GEO_OR_WAF_BLOCKED | Reset, quarantine; отдельный manual review |
| VPN_EXIT_DEGRADED | No credit, no reset |
| Contradictory | Reset and quarantine |

Generic 403/404 и 2xx challenge не доказательство работоспособности. INFRA_EXPECTED требует service-specific evidence; успешный анонимный HTTPS не доказывает вход/оплату. Collector удаляет DIRECT reasons при неполноте, противоречии или отсутствии DNS/TLS.

```mermaid
flowchart TD
    P["Plan and pinned inputs"] --> V["Verified RU exit"]
    V --> C{"Pre-canary healthy"}
    C -->|No| X["Reject exit"]
    C -->|Yes| U["uTLS shard"]
    U --> D{"Post-canary healthy"}
    D -->|No| X
    D -->|Yes| E["Evidence from two ASNs"]
    E --> F{"Complete matrix and valid provenance"}
    F -->|No| I["No credit for incomplete targets; backlog retained"]
    F -->|Yes, trusted schedule or full manual| Q["State update: positive, negative or quarantine reset"]
    F -->|Yes, PR pilot| R["Read-only report"]
```

PR pilots read-only, ordinary manual VPN skipped. Schedule/full manual сохраняют plan binding/backlog до VPN и могут обновлять evidence State только после проверки полных shards (включая разрешённый verified partial mode). [Auto-Promotion](auto-promotion.md) и [архитектура](architecture.md). Исторические исследования [calibration](vpn-evidence-calibration.md), [modernization](pipeline-modernization.md).
