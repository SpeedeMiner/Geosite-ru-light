# Аудит миграции Python → Go

База Python 8bece09, исходный main 5941db47f03d96d8a5ab72044f26848ec36f1d9f. Каждый шаг выполняется в отдельном чате, последовательно в этой ветке. Статус ведётся в описании PR. Предыдущие выводы проверяй заново по исходникам. 

1. P0. Воспроизвести state-persist prepare → push на локальном изолированном Git remote. Сверить vpn_persist_identity.go:58,105,143 и state_codec.go:440. Нормализовать receipt_version (int против json.Number) для reserve, research-only и reserved-evidence. Проверить подмену digest, версии, tip, повтор и CAS. Лог 51536391117/job/159276707297.
2. P0. Согласовать maintenance_cli.go:669,1076 с реальным receipt evidence_contract = 2. Проверить rehearsal и schedule на одинаковом формате, отклонение иной версии и чужого attempt.
3. P1. Восстановить сверку retired-domains.json на base с generations/recoveries из journalReceiptHistory по apply_auto_promotion.py:225–252. Проверить пропажу, расхождение и no-op.
4. P1. Восстановить parking retirement/recovery shadow и validate по apply_auto_promotion.py:385–410. Проверить materialize, caps, dry-run и запрет production parking.
5. P1. Вернуть фильтр reasons, official и weak diagnostic по augment_weekly_vpn_plan.py:105–111. Проверить старую очередь и неподдерживаемые причины.
6. P1. Сверить DNS probe с weekly_vpn_dns_prefilter.py:8–29. Проверить global, массив dns_reason, NXDOMAIN, bogon, неполный ответ и таймаут.
7. P1. Восстановить first_seen_at очереди и scheduler_first_observation по weekly_vpn_scheduler.py:242–255. Проверить старые даты через manifest и State.
8. P2. Вернуть валидируемый импорт auto-direct-traffic-candidates.tsv и объединение provenance по augment_weekly_vpn_plan.py:222–228. Проверить дубли и неверные строки.
9. Сверить DAT/SRS/MRS, delivery, numbered recovery и journal с 8bece09. Проверить digest, CAS, повтор после частичной публикации на фикстурах.
10. Сверить official, corporate и все discover/audit с базой. Проверить DNS, ASN, таймауты, идентичность артефактов и merge provenance.
11. Сверить kit → measure → collect → quarantine. Проверить лимиты, canary, TLS, ASN, missing shards, массивы и привязку evidence.
12. Сверить auto-promotion, maintenance, registration, metrics и review. Проверить pretty v3, канонические хеши, provenance, rollback и shadow_candidates.
13. Проверить все workflow, CLI, outputs, артефакты и оставшиеся Python-вызовы. Итоговая матрица восьми контуров, точные SHA, CI, остаточные риски и статус публикации.

## Правила каждого шага

Прочитай PROJECT_CHECKPOINTS и PR, сверь main, HEAD, CI и предыдущие отметки. Сопоставь git show 8bece09 с текущим кодом. Сначала докажи расхождение, затем исправь только свой пункт и проверь негативные случаи. Windows PowerShell, чистый Go, без WSL и локального bash. Выполни целевые проверки, go test -race ./tools/geosite-delta/... и go vet ./tools/geosite-delta/..., укажи реальные ограничения. Сохраняй fail-closed, пороги и CAS. Обнови .github/PROJECT_CHECKPOINTS.md вместе с изменениями по правилам проекта. Пуш только в ветку этого PR. Отметь [x] после проверки результата на текущем SHA, приведи доказательства в PR. При блокировке оставь [ ] и причину. Не запускай workflow_dispatch, не меняй production state, не сливай PR. Остановись после одного шага.

## Пункт 13. Итоговая матрица аудита, 2026-12-24 UTC

Исходный проверенный HEAD `8e597a90da69300cda3085797824604d8611bb18`, main `5941db47f03d96d8a5ab72044f26848ec36f1d9f`, Python `8bece0911c1aa8e77385154f273a8c91b7a482bc`. F-ID не назначен, R2. Статическая сверка всех восьми контуров и целевые тесты. Результаты предыдущих пунктов сохранены.

| Контур | CLI, outputs и артефакты | Проверка и ограничения |
|---|---|---|
| 1. Сборка и источники | `reviewed-tree`, `source-fetch`, `category-graph`, `fingerprint`, `project-release`, `verify-formats`; DAT/SRS/MRS и checksum | Build SUCCESS, проверки графа и manifest PASS. Полная публикация не выполнялась. |
| 2. Discovery и official | `discover-*`, `import-candidates`, `corporate-discover`, `official-intake`; corporate discovery и official endpoints | Build, corporate-audit, official-endpoints SUCCESS; тесты фильтра и cursor PASS. Внешние источники изменяемы. |
| 3. VPN | `vpn-plan`, `vpn-augment-plan`, `vpn-toolkit`, `vpn-measure`, `vpn-collect-run`, `vpn-evidence`; toolkit, plan, shards, quarantine | Toolkit SUCCESS, проверены identity, DNS и trust. Measure/collect/quarantine SKIPPED в PR CI, live VPN не проверен. |
| 4. State и promotion | `state-codec`, `state-persist`, `auto-promotion`, `promotion-receipts`; receipts, journal и promotion report | Maintenance rehearsal SUCCESS, целевые receipt и registry проверки PASS. Scheduled promotion SKIPPED. |
| 5. Registration и parking | `registration-check`, `parking-audit`, `parking-followup`; registry и shadow reports | Registry integration SUCCESS на исходном HEAD, целевые registry тесты PASS. Живой аудит по расписанию не запускался. |
| 6. Maintenance, review и метрики | `maintenance-rehearse`, `maintenance-prs`, `publish-weekly-review`, `cycle-metrics`; dossier и metrics | Rehearsal SUCCESS, тесты метрик PASS. Dossier, draft, weekly-review и metrics SKIPPED в PR CI. |
| 7. Delivery и recovery | `delivery`, `numbered-recovery`, `journal-release`; bundle identity, digest, CAS и recovery receipt | Целевые delivery и journal тесты PASS. Publish, post-publish, publication-check и recovery SKIPPED. |
| 8. Аудит и наблюдение | `attribution`, `audit-collapse`, `audit-dead`, `schedule-watchdog`, `schedule-incidents`; отчёты и watchdog inventory | Целевые audit/watchdog тесты PASS. Расписания и production-записи не запускались. |

Проверены ссылки `needs.*.outputs`, объявления прямых dependencies и `steps.*.outputs` в основном workflow, имена загрузок и скачиваний, CLI dispatch и остальные workflow. В CI исходного HEAD доступны `geosite-toolchain`, `weekly-vpn-toolkit-1`, `geosite-official-endpoints-1`, `geosite-maintenance-rehearsal-1` и другие артефакты [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/51574991658). Отсутствие артефактов пропущенных jobs ожидаемо и не подтверждает их live-контракты.

Оставшиеся Python-вызовы в `blank.yml` получают версию для fingerprint, сравнивают закреплённую историческую реализацию графа и запускают тесты закреплённого внешнего VPN toolkit. В текущем Go-коде запуск Python не обнаружен. Shell-обёртки сборки, публикации и network namespace остаются инфраструктурой Linux CI.

На Windows с Go 1.26.10 целевые race-тесты восьми контуров и `go vet ./tools/geosite-delta/...` PASS. Полный `go test -race ./tools/geosite-delta/...` FAIL, 75 тестов с платформенными ограничениями Git, symlink, имён файлов и отсутствием bash. [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/51574991658) и [Registry](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/51574991667) SUCCESS на исходном HEAD. Публикация SKIPPED, текущая публикация не проверена. Полный прогон выполнен в чистом checkout с LF и внешними кэшами. Дополнительно workflow contract и отсутствие Python в репозитории проверены с race, PASS. Покрытие IPv4/IPv6 не менялось. Production state не изменялся.
