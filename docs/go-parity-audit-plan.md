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