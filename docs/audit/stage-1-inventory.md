# Аудит документации и архитектуры — этап 1: инвентаризация

Статус: этап 1 завершён (инвентаризация и первичная сверка); последующие этапы не выполнены. Репозиторий [SpeedeMiner/Geosite-ru-light](https://github.com/SpeedeMiner/Geosite-ru-light). Все исходные документы прочитаны через GitHub API на зафиксированном main, для первичной классификации анализировались заголовки, область действия, ключевые утверждения и контекст. Это не исчерпывающая проверка каждого утверждения и внешней ссылки; она предусмотрена этапами 2–5. Документы пока не переписывались.

## 1. Исходный срез

| Объект | Проверенное значение |
|---|---|
| Main | [`e281cb8529f845fec6aeb9e698ae310038610b68`](https://github.com/SpeedeMiner/Geosite-ru-light/commit/e281cb8529f845fec6aeb9e698ae310038610b68) |
| State | [`27681088c073ec6f018919c1748d0a0f8350da27`](https://github.com/SpeedeMiner/Geosite-ru-light/tree/27681088c073ec6f018919c1748d0a0f8350da27) |
| State | schema 2, cycle 2026-12-08 UTC, 215 записей |
| Rolling | [latest-optimized](https://github.com/SpeedeMiner/Geosite-ru-light/releases/tag/latest-optimized), source commit совпадает с main |
| Numbered | [v11.21](https://github.com/SpeedeMiner/Geosite-ru-light/releases/tag/v11.21) |
| DAT | 113036 байт, SHA-256 `ba098e91e33193ebb248a195f1fea7362662e45ad6ae8d3ac716fddc8e98b108` |
| SRS RU | 30277 байт, SHA-256 `f3d87b1a75ec7806f402c5dd0928006ff6e912bf7591e9a954a7d3ee9e37f87f` |
| MRS RU | 32449 байт, SHA-256 `d89db439e56dd9eebfdcd2d979c4ee6ed397330dcdf030feb3db37116a46bd56` |
| Production coverage | RU 4543; BLOCK 44; EPICGAMES 27; 18 категорий |
| Последний schedule | [48030688359](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48030688359), SUCCESS, 2026-12-08 |
| Последний push | [47992248087](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47992248087), SUCCESS |
| PR CI P0.2 | [47991274949](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47991274949), SUCCESS |
| Тесты в предыдущем CI | 180 Python, Go/uTLS; 222 golden (74 × DAT/SRS/MRS) |
| Delivery | 81/81, 43 GitHub + 38 jsDelivr |
| Auto-Promotion | apply, schedule log: no eligible changes; no refs written |
| Открытые issues | 0 (без PR) |

Значения описывают проверенный срез, не константы проекта. Последний schedule: живой кандидат RU 4552 (+9), production projection RU 4543; gate сохранил одобренную базу. VPN 74/74, четыре батча, два независимых RU ASN для каждого хоста, ноль integrity errors и skipped. Релизные размеры и дайджесты получены из GitHub release metadata, тесты/доставка — из уже существовавших логов, новых сборок не запускалось.

Источники: [build log](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48030688359/job/147354610785), [delivery](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48030688359/job/147355505350), [collector](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48030688359/job/147357560839), [auto-promotion](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48030688359/job/147357869366).

## 2. Ветки, PR и восстановление Codex

GitHub API вернул 71 ветку до создания рабочей ветки аудита; дерево main полное (truncated=false). Открытые PR:

| PR | Ветка | Решение |
|---|---|---|
| [#60](https://github.com/SpeedeMiner/Geosite-ru-light/pull/60) | auto/weekly-ru-candidates @ 2e9f922 | Бот-управляемый Draft, не изменять |
| [#46](https://github.com/SpeedeMiner/Geosite-ru-light/pull/46) | audit/ru-domain-liveness @ 88abab6 | Архив исследования, сохранить |
| [#45](https://github.com/SpeedeMiner/Geosite-ru-light/pull/45) | feat/add-ru-blocked-category @ bfee00e | Отдельное предложение, не изменять |

В списке нет docs/current-architecture-audit или ветки с названием Codex; в main нет docs/audit/progress.md. Нет открытого PR этого аудита. Ветки docs/readme-source-attribution-v11-21 и docs/v11-19-distribution-links относятся к прежним документам; их не перезаписывать. Полные истории всех старых архивных веток не проверялись. Облачная VM Codex и неопубликованные коммиты недоступны из GitHub API; нельзя утверждать, что их не существует или они потеряны. Новый журнал восстанавливает доступные сведения, но не подменяет оригинальные результаты Codex.

### Перенесённые сведения из сообщения пользователя о Codex

| Группа RU | Сообщённое число | Доля 4543 |
|---|---:|---:|
| Только внешние | 2795 | 61.52% |
| Только локальный список | 1686 | 37.11% |
| Обе группы | 44 | 0.97% |
| Компактная политика | 18 | 0.40% |
| Всего | 4543 | 100% |

Пользователь сообщил о побайтном совпадении DAT и доставке 81/81. Размер, rolling SHA и delivery подтверждаются независимыми существующими логами, но **разбивка атрибуции пока предварительная**: отсутствует исходный отчёт/манифест Codex с lock SHA, алгоритмом и per-source результатами. Не представлять её как повторно воспроизведённое измерение. Сумма групп арифметически согласована. 1686+18=1704 (37.51%) — потенциальный непересекающийся вклад локального списка и компактной политики при указанном методе, а не число сайтов и не вклад первого источника. 44 пересечения нельзя повторно прибавлять к итоговому числу правил.

Есть готовый [артефакт geosite-source-attribution CI PR70](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47991274949/artifacts/16137001935) с locked/fresh attribution (метаданные подтверждены, ZIP не извлечён на этапе 1). На этапе 2 сначала попытаться извлечь его и/или опубликованный Codex diff, сверить baseline digest и методику. Не запускать повторную дорогую пересборку без отдельной необходимости. Различать порядок назначения первого источника, уникальные потери при исключении одного источника и непересекающиеся группы происхождения.

## 3. Структурная инвентаризация

180 файлов в зафиксированном Git tree; 51 Markdown; 4 дополнительных документальных набора данных; 3 workflow; 50 файлов тестов Python/Go (число файлов, не тест-кейсов). AGENTS.md на исходном main отсутствует.

| Подсистема | Файлы / область | Следующий этап |
|---|---|---|
| CI/CD | .github/workflows/blank.yml, domain-parking-audit.yml, launch-weekly-rehearsal-2026-12-05.yml | 3: условия jobs, права, concurrency, пути; датированный launcher — исторический механизм |
| Входы | data/geosite-inputs.lock.json, tools/locked_geosite_inputs.py, fetch_geosite_sources.py, tools/geosite-delta/input_lock*.go | 2: 10 записей sources в lock плюс domain_list_community, реальные роли/селекция; не смешивать конфиг live с locked |
| Правила | local/ru.txt, local/block.txt, local/categories/epicgames.txt; data/v11-approved-effective-ru.txt, v11-external-domain-review.tsv, auto-direct-traffic-candidates.tsv | 2: positive rules, compact roots, exact/suffix, исключения и основания DIRECT |
| Фильтр | tools/ru-geosite-filter/{build,common,validate,weekly_review,main}.go; internal/ruretired, internal/ruunregistered | 2: источники, нормализация, дедупликация, исключения ICQ/parking/unregistered |
| Gate | tools/geosite-delta/{release_policy,project_release,promotion,discovery,main}.go | 3: семантический diff, floor, projection, promotion-check |
| Атрибуция | tools/audit_source_attribution.py, audit_live_source_attribution.sh | 2: locked/fresh и методика потерь |
| Исследование | tools/discover_corporate_domains.py, tools/geosite-delta/corporate_ct*.go, fetch_geoip_corporate.py, build_domain_research_queue.py, run_corporate_audit.sh, data/corporate_discovery_seeds.tsv | 3: Go CT transport/parser/scheduler, corporate evidence, GeoIP и исследовательская очередь |
| VPN | tools/weekly_run.py, weekly_vpn_plan.py, augment_weekly_vpn_plan.py, weekly_vpn_utls.py, weekly_vpn_budget.py, weekly_vpn_admission.py, weekly_vpn_canary.py, weekly_vpn_classify.py, weekly_vpn_collect.py, tools/utls-probe/ | 3: daily budget, uTLS, independent ASN, collector, fail-closed |
| Quarantine | tools/domain_verification_state.py, persist_domain_verification.py, check_domain_registration.py | 3: schema, UTC, streak, registry, terminal statuses |
| Auto-Promotion | tools/apply_auto_promotion.py, data/auto-promotion-receipts/, tests/routing_assertions.yaml | 3: trust, current state, receipts, cap, transaction |
| Публикация | tools/build_geosite_dat.sh, build_geosite_srs.{py,sh}, build_geosite_mrs.{py,sh}, publish_geosite_release.sh, verify_geosite_distribution.py, check_bundle_identity.py | 3: formats, bundle, no-op, delivery |
| Recovery | data/geosite-recovery-releases.json, tools/verify_numbered_geosite_recovery.py, stage_geosite_rollback.py, tools/geosite-delta/input_lock*.go | 3: immutable numbered release / recovery |
| Исследование парковок | tools/audit_domain_parking.py, audit_parking_followup.py, domain-parking-audit.yml | 3: отделить исследование и одобренные production-исключения |
| Tests | tools/test_*.py, Go *_test.go, tests/routing_assertions.yaml | 3/5: contracts, CI, документационные примеры |

## 4. Полный реестр документации

Категория A — 11 основных/смешанных технических документов для проверки и актуализации. Исторические фрагменты в них не переписывать задним числом.

| Документ | Первичная оценка | Действие |
|---|---|---|
| [README.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/README.md) | Устарел текущий срез; историческая атрибуция обозначена корректно | Обновить входную страницу; не выдавать v11.21 за rolling |
| [docs/project-passport.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/project-passport.md) | Устарел существенно | Пересобрать паспорт на основании кода; убрать старую периодичность, dry-run и предпусковой план из действующей части |
| [docs/pipeline-modernization.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/pipeline-modernization.md) | Смешанный: исторические этапы и частично актуальный daily contract | Сохранить историю; выделить действующий контракт и ссылки на P0–P0.2 |
| [docs/stage3-auto-promotion.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/stage3-auto-promotion.md) | Исторический rollout ошибочно может читаться как текущая политика | Сохранить историю, добавить ссылку на новый эксплуатационный документ |
| [docs/stage3-source-attribution.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/stage3-source-attribution.md) | Методика полезна; таблица от 05.12 до демоции | Сохранить измерение и уточнить методику/артефакты; добавить актуальный срез только с доказательствами |
| [docs/reproducible-build.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/reproducible-build.md) | Частично устарел (Monday) | Обновить cadence; проверить команды, pin и offline replay |
| [docs/release-recovery.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/release-recovery.md) | Требует сверки с текущим recovery и MRS | Проверить rollback/numbered manifest, SRS/MRS, publisher, publish-only recovery |
| [docs/weekly-vpn-review.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/weekly-vpn-review.md) | Существенно устарел | Заменить описание текущего ежедневного uTLS-контура; старый weekly режим обозначить как историю |
| [docs/weekly-vpn-russian-canary.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/weekly-vpn-russian-canary.md) | Требует сверки с P0 | Сверить pre/post-canary, бюджет и admission; сохранить свидетельства пилота |
| [docs/utls-russian-trusted-ca.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/utls-russian-trusted-ca.md) | Тематический документ; сверить текущий trust | Сохранить пилот; уточнить реальный trust store и границы действия |
| [docs/vpn-evidence-calibration.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/vpn-evidence-calibration.md) | Исторический PR 62 с полезной действующей политикой | Сохранить измерения; сослаться на актуальные classifier/rotation/ASN safeguards |

Категория H — 40 исторических Markdown-документов. Проверены по содержимому/назначению, не являются действующим runbook. Сохранить в исходном виде; при необходимости обозначить исторический статус или добавить ссылку на актуальный документ, не менять цифры и результаты исходных исследований. Не считать указанный в старом отчёте status PR актуальным.

| Документ | Историческая область |
|---|---|
| [docs/aviation-hosts-lib4u-audit.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/aviation-hosts-lib4u-audit.md) | Аудит восьми aviation hosts и lib4u |
| [docs/dme-market-routing.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/dme-market-routing.md) | Обоснование точного DME procurement endpoint |
| [docs/icq-parking-audit-2026-12-05.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/icq-parking-audit-2026-12-05.md) | Исторические сетевые и регистрационные доказательства, не разрешение исключений |
| [docs/research/2026-11-20-ru-geoblock/README.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/research/2026-11-20-ru-geoblock/README.md) | Решение по Habr и региональным ограничениям |
| [docs/research/2026-12-02-weekly-ru-candidates.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/research/2026-12-02-weekly-ru-candidates.md) | Срез 85 suffix-кандидатов |
| [docs/research/2026-12-02-weekly-ru-followup.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/research/2026-12-02-weekly-ru-followup.md) | Продолжение оценки 85 кандидатов, ограничения наблюдений |
| [docs/rockblack-source-audit.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/rockblack-source-audit.md) | Срез RockBlack/GeoIP относительно v11.11 |
| [docs/ru-airports-and-logistics-20261113.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/ru-airports-and-logistics-20261113.md) | Измерения аэропортов и логистики |
| [docs/ru-aviation-followup-20261113.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/ru-aviation-followup-20261113.md) | Измерения после v11.13 |
| [docs/ru-cargo-booking-followup-20261113.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/ru-cargo-booking-followup-20261113.md) | Грузовые/booking endpoints после v11.14 |
| [docs/ru-services-wide-review-20261113.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/ru-services-wide-review-20261113.md) | Исследование 227 имён |
| [docs/ru-unregistered-exclusions-2026-11-24.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/ru-unregistered-exclusions-2026-11-24.md) | 29 проверенных исключений |
| [docs/ru-unregistered-followup-2026-11-25.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/ru-unregistered-followup-2026-11-25.md) | Два дополнительных исключения |
| [docs/v11-1-cdn-audit.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-1-cdn-audit.md) | Решения v11.1, pinning и источники |
| [docs/v11-2-reviewed-domains.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-2-reviewed-domains.md) | Решения v11.2 |
| [docs/v11-3-build-reliability.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-3-build-reliability.md) | История сборки v11.3 |
| [docs/v11-4-corporate-audit.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-4-corporate-audit.md) | Первоначальная реализация corporate audit |
| [docs/v11-5-release-gate-hardening.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-5-release-gate-hardening.md) | Исторический release gate |
| [docs/v11-5-weekly-review.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-5-weekly-review.md) | Первоначальная недельная очередь |
| [docs/v11-6-alt-linux.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-6-alt-linux.md) | ALT Linux |
| [docs/v11-7-vendor-endpoints.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-7-vendor-endpoints.md) | Точные vendor endpoints |
| [docs/v11-8-transport-intercom-payments.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-8-transport-intercom-payments.md) | Транспорт, домофоны, платежи |
| [docs/v11-9-russia-verified-hosts.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-9-russia-verified-hosts.md) | Измеренные хосты и BLOCK |
| [docs/v11-10-functional-sdk-routing.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-10-functional-sdk-routing.md) | Функциональные SDK |
| [docs/v11-11-service-companions.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-11-service-companions.md) | Точные service companions |
| [docs/v11-12-aviation-rutube.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-12-aviation-rutube.md) | Aviation / RUTUBE |
| [docs/v11-13-airports-and-logistics.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-13-airports-and-logistics.md) | Аэропорты и логистика |
| [docs/v11-14-aviation-hosts.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-14-aviation-hosts.md) | Четыре авиационных хоста |
| [docs/v11-15-cargo-aviation.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-15-cargo-aviation.md) | Грузовая авиация |
| [docs/v11-16-verified-ru-services.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-16-verified-ru-services.md) | 15 verified hosts |
| [docs/v11-17-wide-ru-review.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-17-wide-ru-review.md) | 640 exact additions |
| [docs/v11-18-queue-closed.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-18-queue-closed.md) | Закрытие исторической очереди |
| [docs/v11-18-reviewed-regional-ru.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-18-reviewed-regional-ru.md) | 406 exact additions |
| [docs/v11-19-public-ip-checkers.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-19-public-ip-checkers.md) | 83 IP-checker exact hosts |
| [docs/v11-20-reviewed-services.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-20-reviewed-services.md) | 110 exact additions |
| [docs/v11-21-reviewed-services.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-21-reviewed-services.md) | Номерной релиз, 172 exact additions |
| [docs/v11-block-policy-review.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-block-policy-review.md) | Историческое решение BLOCK и 4PDA |
| [docs/v11-coverage-audit.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-coverage-audit.md) | Ранний аудит v11, рабочие ссылки/PR относятся к тому времени |
| [docs/v11-domain-attribution-sources.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-domain-attribution-sources.md) | Исторический каталог источников и иерархия доказательств |
| [docs/v11-russian-tls-audit.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/v11-russian-tls-audit.md) | Историческое измерение Globalping и российского TLS |

Дополнительные четыре документальные таблицы/списки (инвентаризированы по дереву; содержимое больших наборов не перечитывалось):

- docs/research/2026-11-20-ru-geoblock/observations.tsv — измерения региональных ограничений.
- docs/ru-audit-unknown-2026-11-25.txt — архив UNKNOWN; используется в ротации, не редактировать.
- docs/v11-17-rule-evidence.tsv и docs/v11-18-rule-evidence.tsv — доказательства номерных расширений, не редактировать.

## 5. Первичные подтверждённые расхождения

| ID / приоритет документации | Документ и утверждение | Источник истины | План исправления |
|---|---|---|---|
| D01 высокий | README L7: rolling 4604, dry-run от 05.12 | schedule 48030688359 build/auto-promotion, rolling metadata | Привязать актуальный срез 4543/apply к источнику и дате, v11.21 оставить историческим |
| D02 высокий | Passport L20–48: старые числа/digests, dry-run | release metadata, state SHA, schedule | Обновить паспорт, отделить номерной и rolling |
| D03 высокий | Passport L213 и reproducible-build L11: Monday 00:00 UTC | [.github/workflows/blank.yml L33-L35](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/.github/workflows/blank.yml#L33-L35) | Daily 00:00 UTC / 05:00 UTC+5, реальный запуск может задерживаться |
| D04 высокий | Passport L199: два недельных успеха | [tools/domain_verification_state.py L117-L142](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/domain_verification_state.py#L117-L142), [tools/apply_auto_promotion.py L149-L183](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/apply_auto_promotion.py#L149-L183) | Два последовательных UTC-дня, >=20h, 2 ASN и согласованные DIRECT-основания |
| D05 высокий | Passport L201: три неуспешных цикла | plan(), streak() в tools/apply_auto_promotion.py; daily contract в pipeline-modernization | Четыре подтверждённых 9-дневных цикла (>=27 дней) и свежая регистрационная проверка; старый weekly режим исторический |
| D06 высокий | Passport L209 и stage3-auto-promotion: боевого apply ещё нет | [receipt](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/data/auto-promotion-receipts/951c009c975155e21e4273dd1a674fbe0f17c106.json), [commit](https://github.com/SpeedeMiner/Geosite-ru-light/commit/ac6687bfbb556def08cd96569cb39cad886406db), run 47817025970 | Зафиксировать 3 применённых full, RU 4540→4543; сам job success, workflow failure из-за независимого VPN; последующий schedule success/no-op |
| D07 высокий | weekly-vpn-review L3–7: Monday, исключение UNKNOWN из проверки, ordinary TLS, только read-only evidence | daily plan/state, tools/weekly_vpn_utls.py, tools/utls-probe/, workflow jobs | Описать текущую daily rotation, uTLS, collector, quarantine; исторический текст сохранить |
| D08 высокий | pipeline-modernization L156: schedule без quarantine может reconcile; L224: AUTOPROMOTION_MODE остаётся dry-run | [.github/workflows/blank.yml L954](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/.github/workflows/blank.yml#L954), L1037–1042, [tools/apply_auto_promotion.py L422-L461](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/apply_auto_promotion.py#L422-L461), PR70 | Schedule требует успеха всех 4 VPN jobs; обычный manual — все skipped, schema2 current UTC; full manual dry-run. Не обещать apply при stale/missing state |
| D09 средний | pipeline-modernization L169 "proposed" / L177 daily contract, L164 "current UTC week" | cron, tools/weekly_run.py cycle_date(), actual schedule | Пометить переход реализованным, прежний rehearsal историческим |
| D10 высокий | passport rollout L267–279: план ввода в эксплуатацию | PR68–70, production schedule, receipts | Заменить действующий статус на deployed с проверенными фактами; не обещать абсолютную стабильность |
| D11 средний | source-attribution L17 и README L16: декабрьский pre-demotion и v11.21 срезы | existing attribution artifact, lock revision | Сохранить исторические цифры, не переносить автоматически; новое измерение снабдить доказательствами |
| D12 средний | старые weekly/ASN/canary документы не отражают P0 budget | [tools/weekly_vpn_budget.py L12-L13](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/weekly_vpn_budget.py#L12-L13), PR68, P0 tests | Отдельные 6 real attempts и 10 combined ASN skips, pool max 16, verified ASN, fail-closed/cleanup |
| D13 средний | release-recovery: раздел SRS, нужно сверить MRS и publish-only | build_geosite_mrs.py, verify_geosite_distribution.py, workflow inputs | Проверить актуальность recovery, все форматы и manifest; это проверка полноты, не утверждение о неисправности |
| D14 средний | нет единого текущего описания режимов workflow и причин no-op | [.github/workflows/blank.yml L9-L49](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/.github/workflows/blank.yml#L9-L49), PR70, tests/test_promotion_workflow через tools/test_promotion_workflow.py | Добавить матрицу schedule/push/PR/PR pilot/manual/full/publish-only и пояснение сохранения базы |
| D15 средний | README выводит историческую долю источников на первый план, недостаёт текущей концепции | production evidence, receipt, routing policy | Сформулировать проект как контролируемую систему правил DIRECT, а не простой агрегатор; не утверждать, что RU означает владение/доступность всех сайтов |

Приоритеты относятся к документационному риску, не к подтверждённым дефектам кода. На этапе 1 не утверждаем наличие production-багов. Отдельно зафиксирована операционная граница: production schedule no-op проверен, ручной no-op после PR70 в актуальных логах не подтверждён, прежний ручной run 47817025970 был до P0.2; тесты покрывают новый контракт. Не инициировать ручной apply ради документации.

## 6. План структуры документации (предложение, не выполнено)

- README: концепция, основные гарантии, актуальный срез и пути подключения; подробности ссылками.
- project-passport: сохранить роль обзорного индекса, привязать измерения к SHA; не дублировать runbook.
- routing policy + sources/attribution: основания DIRECT, compact roots, source trust, пересечения, локальный вклад.
- architecture/verification: диаграммы workflow и жизненного цикла, uTLS, VPN, research/quarantine.
- auto-promotion: текущий алгоритм и доказательства, режимы, transaction/receipts, cap.
- release/operations: расширить существующие reproducible-build/release-recovery, отдельно краткий runbook; ссылки на тесты.
- Исторические 40 документов и четыре приложения не менять без необходимости; сохранять оригинальные измерения.

Этап 2 — концепция, источники, политика и атрибуция. Этап 3 — технический аудит кода, точная матрица jobs, классификаторы, безопасность. Этап 4 — редактирование существующих и необходимых новых документов. Этап 5 — ссылки, примеры, diff, CI и итоговый отчёт. Для каждого технического утверждения приводить path/function/test или подтверждённый run, не повторять full сборки и VPN. Один полный CI в конце, обычный PR CI может запускаться автоматически при изменении docs/**.

## 7. Ограничения и инварианты

Изменять только Markdown внутри docs/audit на этапе 1. Не изменять main, state, local, data, code, workflows, tests, переменные, выпуск или PR60/46/45. Не добавлять vpn-live-test. Не сливать PR. Проверить удалённый diff и доступность обоих документов. CI — не критерий завершения инвентаризации, финальный зелёный CI обязателен до готовности документационного PR. Не считать результатами текущего агента непроверенные данные Codex, не делать сетевые проверки доменов, не обещать восстановление VM.
