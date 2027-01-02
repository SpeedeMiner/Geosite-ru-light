# Паспорт проекта Geosite-ru-light

## Текущее состояние кода — 2 января 2027 UTC

Актуальный `origin/main` — [b8a837e7](https://github.com/SpeedeMiner/Geosite-ru-light/commit/b8a837e7065410f43adc58b1a0adbe96f80e9991), после выполнения этапов 1–4 автоматизации (PR `#289`–`#296`). Кодовая база полностью на Pure Go (`go 1.26.10` в `go.mod`); Python-инструменты и тесты удалены, CI выполняет `go test -race ./...`. CLI `tools/geosite-delta` предоставляет единые точки входа поверх пакетов `internal`. Исторические измерения далее сохраняют свои даты.

| Пакет | Ответственность |
| --- | --- |
| `internal/common` | JSON, SHA-256, домены, DNS, запуск процессов и сетевые проверки |
| `internal/lockcas` | Закрепление входов, CAS, материализация и fingerprint |
| `internal/discovery`, `internal/geosite` | Сканеры кандидатов и декодирование GeoSite DAT |
| `internal/observability` | Метрики циклов, watchdog и аудит доменов |
| `internal/formats` | DAT, SRS, MRS, проверка форматов и граф категорий |
| `internal/vpntunnel` | VPN runtime, бюджет, DNS prefilter, receipts и измерения |
| `internal/corporate` | Корпоративное discovery и ASN inventory |
| `internal/release`, `internal/journal` | Публикация, доставка, sealing и журнал транзакций |
| `internal/ruretired`, `internal/ruunregistered` | Учёт вывода и исключения RU-правил |

Этапы 1–4 автоматизации (`#289`–`#296`):
- **Этап 1 (`#289`, `#291`):** 7-цикловый автоматический обход `1/7` явных RU-правил (`PublishedAuditShards = 7`, `vpnPrescreenShard`, `vpnPrescreenCatchUpDays`, `vpnPrescreenRootCovered`), приоритетная проверка новых/изменённых доменов и передача подозрительных на RU VPN-выходы (`timeout-minutes: 10`).
- **Этап 2 (`#290`, `#292`):** 7-состоянийная политика быстрого удаления парковок и закрытых сервисов (1 подтверждённый цикл для подтверждённой заглушки истечения срока и `UNKNOWN` с 4 предохранителями, 3 цикла для обычной парковки `PARKED`, доппроверка для продажи/редиректов, проверка регистрации для `NXDOMAIN`, повтор для WAF/таймаута/TLS, автовозврат восстановившихся доменов).
- **Этап 3 (`#293`):** 6-уровневый приоритет источников (`discovery_priority.go`), read-only `geosite-delta triage-candidates`, разбор 240 кандидатов (`0` без причины, 7 удалено, 233 отсортированы в `data/research-queue.tsv`) и исправления фильтров (`schema v3`, UTF-8 BOM, `devNN`, `.pro` в APK-экстракторе).
- **Этап 4 (`#295`, `#296`):** автоочистка и дедупликация очереди (`import-candidates --prune-only`), приоритетные повторы, перенос решений сверх суточных лимитов до 7 UTC-суток (`auto_promotion_carryover.go`), защита от повторного импорта (`--retired data/retired-domains.json`, допуск `status == "restored"`), самовосстановление публикации (`journal-release recover-scheduled --auto-complete`), подавление штатных и самовосстановленных алертов (`schedule-alert-eval` в `blank.yml` и `schedule-watchdog.yml`), `go test -race ./...` в CI.

Режимы `AUTOPROMOTION_MODE` и `AUTOPARKING_MODE` управляются через Repository Variables (`vars.*`). Ожидаются 43 Release assets и 37 CDN downloads (всего 80).

PR [#217](https://github.com/SpeedeMiner/Geosite-ru-light/pull/217) подключил research queue к VPN-планировщику и уточнил подтверждение RU ASN. [#218](https://github.com/SpeedeMiner/Geosite-ru-light/pull/218) разрешил parking apply через существующий write gate и общие лимиты. [#219](https://github.com/SpeedeMiner/Geosite-ru-light/pull/219) отделил 21-дневный daily cooldown от failure backoff. [#220](https://github.com/SpeedeMiner/Geosite-ru-light/pull/220) обновил VPN exit metadata и canary. [#221](https://github.com/SpeedeMiner/Geosite-ru-light/pull/221) ограничил повторные jsDelivr purge и оставил `geosite_mrs.sha256sum` только в GitHub Release.

CI исходных HEAD и merge SHA приведены в [журнале](../.github/PROJECT_CHECKPOINTS.md). Merge и успешный CI сами по себе не подтверждают публикацию или изменение покрытия IPv4/IPv6. Для проверки доставки нужны отдельные production run и receipts.

## Исторический срез 9 декабря

Проверенный срез: 9 декабря 2026 UTC, кодовый main [93a12f74](https://github.com/SpeedeMiner/Geosite-ru-light/commit/93a12f74063e2237c6299c1ce2e3371e1c678e20), после PR #114–116. Документ описывает контракт этого среза, а не live-статус будущих запусков. Исторические показатели атрибуции и State за 8 декабря сохранены с датой.

## 1. Назначение и границы

GeoSite RU Light — управляемая доменная база раздельной маршрутизации российских сервисов с сохранением утверждённого покрытия и compact roots России, Беларуси и Казахстана. Приоритет развития — ASN-first discovery полезных доменов российских корпораций на основе актуального корпоративного inventory Geoip-ru-server, без собственной ручной копии ASN. BY/KZ — только возможное присутствие этих корпораций, не самостоятельное национальное discovery или отдельный VPN-контур. Сборка не задаёт выходы. Цель — обоснованное DIRECT-покрытие с ограничением scope, а не исчерпывающий список российских сайтов. Зарубежный endpoint может быть необходим инфраструктурному сервису; доступность, язык и ASN сами по себе не определяют политику. BLOCK не является дополнением RU.

Pure Go — основной язык проекта; миграция прикладной логики на Go завершена. YAML и минимальный shell используются для штатной CI-оркестрации. Порядок работ и исторический checklist — [план развития](development-plan.md).

## 2. Исторический срез production и релизы (9 декабря)

| Параметр | Значение |
| --- | --- |
| Rolling tag | [latest-optimized](https://github.com/SpeedeMiner/Geosite-ru-light/releases/tag/latest-optimized) |
| RU / BLOCK / EPICGAMES | 4543 / 44 / 27 |
| Категории | 18: RU, BLOCK и 16 отдельных Hydra |
| DAT | 113036 байт |
| DAT SHA-256 | `ba098e91e33193ebb248a195f1fea7362662e45ad6ae8d3ac716fddc8e98b108` |
| RU SRS SHA-256 | `f3d87b1a75ec7806f402c5dd0928006ff6e912bf7591e9a954a7d3ee9e37f87f` |
| RU MRS SHA-256 | `d89db439e56dd9eebfdcd2d979c4ee6ed397330dcdf030feb3db37116a46bd56` |
| Numbered | [v11.21](https://github.com/SpeedeMiner/Geosite-ru-light/releases/tag/v11.21), 4619 RU, DAT 114562 байта |
| Независимый policy floor | v11.5 |
| Исторический schedule до R10.9 | [48030688359](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48030688359), success |
| Полный ручной цикл R10.9 | [48339642959](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48339642959), success; 329 Python tests |
| VPN / доставка | 75/75 целей с 2 RU ASN; 81/81 загрузок |
| Auto-Promotion | configured apply, manual effective dry-run, no eligible changes |
| State | [d5b07001](https://github.com/SpeedeMiner/Geosite-ru-light/tree/d5b07001b7179ba5a0e46a1f84a9cd11b25ee425), schema 2, 250 tracked, 74 newly recorded cycles, 2026-12-09 UTC |

Numbered v11.21 — не текущий rolling. Исторический live candidate 8 декабря: 4552, одобренная projection 4543. Последний ручной live gate 9 декабря прошёл, semantic delta 0. Публикация может изменять metadata и другие файлы без изменения DAT. SHA берутся из release metadata и проверенных CI, не из предполагаемой новой сборки.

## 3. Входы и вклад

Исторический срез 9 декабря: 10 загружаемых источников (2 Tier-1 + 8 Tier-2). P0 от 12 декабря: текущий набор — 9 загрузок (2 Tier-1 + 7 Tier-2), VPNyasha исключён без замены, отдельное закреплённое дерево v2fly. DigneZzZ исключён из активного импорта. 1885 непустых правил local/ru.txt и 1633 typed entries approved manifest (1487 full); external review — 332 решения (60 reject, 63 hold, 209 confirmed) — размеры входов, не уникальное покрытие.

Locked attribution [CI artifact](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47991274949/artifacts/16137001935) подтверждает потерю 1686 правил (37,11%) без local, включая 1575 full и 111 domain. 18 compact roots действуют независимо. Полная provenance partition Codex не подтверждена; individual ablations нельзя суммировать как доли рынка. [Политика и таблица источников](routing-policy.md), [полный отчёт](audit/stage-2-policy-sources-attribution.md).

## 4. Сборка и исследование

См. [граф и матрицу workflow](architecture.md). Daily cron `17 1 * * *` (01:17 UTC / 06:17 UTC+5), фактическое время запуска может задерживаться. `weekly-*`, `weekly_*` и `full_weekly_run` — исторические имена для совместимости. Locked build для PR/push/ordinary manual, live + projection для schedule (после idle recovery)/full manual (forced promotion dry-run); explicit recovery — exact journal без новой сборки. Gate сверяет rolling, независимый floor, approved manifest, review decisions и protected categories. Выходы DAT, SRS v1, MRS domain. 43 GitHub assets и 37 CDN files (всего 80; `geosite_mrs.sha256sum` только в Release) проверяются по sealed manifest.

Corporate discovery: CORE policy/ASN, CT/SAN и seeds формируют исследовательские кандидаты. Без суточной квоты; до 160 VPN целей за запуск, 20/батч, максимум 4 батча одновременно, два проверенных RU ASN, uTLS Chrome, обязательный canary 3/5 до и после. Архив 327 UNKNOWN разбит на 9 стабильных групп. Подробнее [VPN evidence](weekly-vpn-review.md).

## 5. State и применение

Историческое распределение State за 8 декабря (215 записей); срез 9 декабря содержал 250 записей. На 15 декабря State хранится в schema 3: [проверенный tip 2c04f72c](https://github.com/SpeedeMiner/Geosite-ru-light/tree/2c04f72ce018155e58840f2807c7e46b6badb259), компактный storage envelope с неизменной логической daily schema 2. Текущее распределение по статусам здесь не пересчитано.

| Статус | Число на 8 декабря |
| --- | ---: |
| quarantined | 192 |
| active | 12 |
| ready_for_promotion | 7 |
| ready_for_unregistered_exclusion | 1 |
| promoted | 3 |
| Всего | 215 |

Ready не означает approval. Положительные кандидаты требуют два последовательных UTC дня, >=20h, двух ASN в каждом и пересечения разрешённых DIRECT reasons. Для автоматического исключения опубликованного UNKNOWN — 4 отрицательных 9-дневных цикла, >=27 elapsed days, актуальное registry proof и точный scope; подтверждённые заглушки истечения срока и закрытия сервиса (`UNKNOWN`) обрабатываются по 7-состоянийной политике с 4 предохранителями (1 цикл; обычная парковка `PARKED` — 3 цикла). Не удалять по WAF/таймауту/TLS-ошибке alone. Safety cap 50/20 с учётом уже применённых операций за цикл; остаток сверх лимита переносится до 7 UTC-суток без потерь (`auto_promotion_carryover.go`).

Первый фактический apply [run 47817025970](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47817025970) записал три full правила: 1tv.com, band.link, cabinet-web-service.com. [Receipt и main commit](https://github.com/SpeedeMiner/Geosite-ru-light/commit/ac6687bfbb556def08cd96569cb39cad886406db), RU 4540→4543, доставка 81/81. Job success, весь исторический run failure из-за отдельного VPN job до P0.2. Последующий schedule 48030688359 полностью success, apply/no-op. Manual ordinary после PR70 проверен тестами, отдельного live run ещё нет в проверенных данных. [Политика Auto-Promotion](auto-promotion.md), [runbook](operations.md).

## 6. Ключевые компоненты — историческая карта

| Компонент | Код / данные |
| --- | --- |
| CI | [.github/workflows/blank.yml](../.github/workflows/blank.yml) |
| Источники | [lock](../data/geosite-inputs.lock.json), `internal/lockcas` |
| Правила | [local](../local/ru.txt), [manifest](../data/v11-approved-effective-ru.txt), [review](../data/v11-external-domain-review.tsv) |
| Сборка и gate | [ru-geosite-filter](../tools/ru-geosite-filter/), [geosite-delta](../tools/geosite-delta/) |
| Research | `internal/corporate`, `internal/discovery`, `tools/geosite-delta` |
| VPN | `internal/vpntunnel`, [uTLS](../tools/utls-probe/) |
| State и promotion | `tools/geosite-delta`, `internal/journal` |
| Release | `internal/release`, [recovery](release-recovery.md) |

## 7. Завершённые этапы и оставшиеся ограничения

R10.9 и исправления #115/#116 внедрены. Реальная публикация и verified no-op проверены; полный ручной live-цикл прошёл (761 s от build до promotion). Последующие штатные schedule за 11–14 декабря зафиксированы в журнале. [Production recovery 49134008623](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/49134008623) 13 декабря: exact origin уже совпадал, publisher skipped, независимая доставка 81/81, [completion receipt](https://github.com/SpeedeMiner/Geosite-ru-light/blob/8ae381bd1f092260dddf54ee5e7a36e02aed43ec/delivery.json). Это подтверждает наблюдавшийся сценарий recovery/completion, не все fault paths. Не путать dry-run с apply. Подробные ссылки и SHA — [журнал приёмки](audit/progress.md).

Модернизация внедрена, не только запланирована: daily rotation, CT/CORE, uTLS, strict trust fallback, state и exact apply. [PR68](https://github.com/SpeedeMiner/Geosite-ru-light/pull/68) — bounded VPN selection; [PR69](https://github.com/SpeedeMiner/Geosite-ru-light/pull/69) — isolation test env; [PR70](https://github.com/SpeedeMiner/Geosite-ru-light/pull/70) — strict manual/schedule guards. История: [pipeline modernization](pipeline-modernization.md). Новых воспроизведённых P0/P1 в статическом аудите нет. Это не гарантия отсутствия дефектов. T01–T08 и границы проверки — [технический отчёт](audit/stage-3-architecture.md), [runbook](operations.md).

## 8. Связанные проекты

| Репозиторий | Роль |
| --- | --- |
| [Geosite-ru-light](https://github.com/SpeedeMiner/Geosite-ru-light) | Основная доменная база и исследовательский конвейер |
| [Geosite-ru-server](https://github.com/SpeedeMiner/Geosite-ru-server) | Производная серверная RU-база, синхронизация отдельно |
| [Geoip-ru-server](https://github.com/SpeedeMiner/Geoip-ru-server) | Динамический корпоративный ASN/CORE источник v41+ |
| [RU-Speede-VPN](https://github.com/SpeedeMiner/RU-Speede-VPN), [MyRoute](https://github.com/SpeedeMiner/MyRoute) | Клиентские профили и действия маршрутизации |
| [reality-scanner-v2](https://github.com/SpeedeMiner/reality-scanner-v2) | Отдельный исследовательский инструмент |

Расписания и актуальные релизы связанных репозиториев проверяются отдельно; этот паспорт не утверждает их текущую синхронизацию.


## 9. Документы

[README](../README.md) · [Архитектура](architecture.md) · [Политика](routing-policy.md) · [VPN](weekly-vpn-review.md) · [Auto-Promotion](auto-promotion.md) · [Runbook](operations.md) · [Воспроизводимость](reproducible-build.md) · [Журнал аудита](audit/progress.md).

### Incident #129 — durable locked input storage (proposed)

P0 PR #133 was merged at `b8d3936bf0edffec623ec68ed1c8dd2de453df4a`; [production run 49002509693](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/49002509693) published and independently verified 81/81 downloads. This is an isolated source-retirement operational factor, not a comparable pre/post Contour 3 measurement. P1/P2 proposes extension of the existing verified archive with public content-addressed Release storage (`locked-inputs-cas`) and structured diagnostics; see `docs/reproducible-build.md` and `docs/operations.md`. The owner selected same-repository Release assets; CI acceptance and post-merge seed/readback remain distinct prerequisites. No change to live freshness, semantic gates, transaction/ACTIVE policy, or benchmark methodology is authorized by this note.
