# Журнал аудита Geosite-ru-light

Этот файл — восстановленная точка продолжения после прерванной облачной задачи Codex; оригинальный неопубликованный журнал недоступен. Рабочая ветка `docs/current-architecture-audit`, основана на `e281cb8529f845fec6aeb9e698ae310038610b68`. Статус: этапы 1–5 завершены в указанном объёме; PR #71 остаётся Draft. Перед merge проверить CI точного финального head и ограничения отчёта этапа 5.

## Источники истины и сохранённые результаты

- [Отчёт этапа 1](stage-1-inventory.md): полный реестр 51 Markdown и 4 приложений, структурная инвентаризация, 15 первичных расхождений, план дальнейшей работы.
- Main `e281cb8529f845fec6aeb9e698ae310038610b68`, state `27681088c073ec6f018919c1748d0a0f8350da27` (215 строк, schema 2, cycle 2026-12-08).
- [Последний подтверждённый schedule](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48030688359) — success; 74/74 VPN, auto-promotion apply/no-op, delivery 81/81, 180 Python и 222 golden; RU 4543, BLOCK 44, EPICGAMES 27, 18 категорий.
- Rolling DAT `ba098e91e33193ebb248a195f1fea7362662e45ad6ae8d3ac716fddc8e98b108`, numbered v11.21. Срезы не заменяют новые факты при изменении main.
- Исторический apply: [47817025970](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47817025970), job применил и доставил 3 full rules, весь run failure (VPN), [commit ac6687b](https://github.com/SpeedeMiner/Geosite-ru-light/commit/ac6687bfbb556def08cd96569cb39cad886406db).
- [Отчёт этапа 2](stage-2-policy-sources-attribution.md): ZIP [CI artifact 16137001935](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47991274949/artifacts/16137001935) извлечён, locked baseline равен rolling SHA, 10 digests совпадают с lock. Подтверждена уникальная потеря 1686 (1575 full + 111 domain), 37.11% при исключении local. 18 compact roots — независимая политика. Codex partition 2795/1686/44/18 полностью не подтверждена: original report отсутствует, ablation не является provenance partition. Не повторять сборку или attribution.

- [Этап 3](stage-3-architecture.md): проверены guard P0.2, строгий TLS, VPN budgets, daily state, receipt/transaction, gate и 43+38 delivery. CI этапов 1–2 success. T01–T08: нет нового воспроизведённого P0/P1, ручной ordinary после PR70 не подтверждён production, publish-only не привязан явно к promotion receipt, partial transaction требует reconciliation; внешняя wrapper/CT и general IDN equivalence ограничены evidence.

## Выполнение

| Этап | Статус | Результат |
|---|---|---|
| 1. Инвентаризация | DONE | Ветки/PR, все Markdown получены и классифицированы, рабочие расхождения зафиксированы |
| 2. Концепция и источники | DONE | [Аудит политики и атрибуции](stage-2-policy-sources-attribution.md): 10 активных входов + v2fly, 13 ablations, local loss 1686/4543 (37.11%), 18 compact roots |
| 3. Архитектура | DONE | [Технический аудит](stage-3-architecture.md): matrix jobs/modes, VPN/uTLS, state, promotion, gates/recovery, test evidence, T01–T08 |
| 4. Документация | DONE | [Отчёт этапа 4](stage-4-documentation.md): README, паспорт, architecture/routing/auto-promotion/operations, VPN, replay/recovery, исторические notices |
| 5. Финальная проверка | DONE (CI финального head отдельно) | [Итоговый отчёт](stage-5-final-review.md): проверены links/anchors, claims, syntax, прежний CI; Mermaid render/часть HTTP links и live client tests не подтверждены |

## Перед слиянием

1. Прочитать [финальный отчёт](stage-5-final-review.md) и diff [PR #71](https://github.com/SpeedeMiner/Geosite-ru-light/pull/71). Проверить CI именно последнего head и отсутствие конфликтов.
2. Визуально проверить пять Mermaid-схем на GitHub; проверить исторические CA URLs при доступности. Не считать syntax review рендером, а отсутствие доступа — доказательством dead link.
3. Сверить main/state/release read-only. Не менять production code, workflows, lists, state, receipts, release/config или PR45/46/60. Не повторять attribution/VPN/apply ради документации.
4. T01–T08 и регистрация v11.21 в recovery registry — отдельные возможные задачи, не исправления этого PR.
5. PR остаётся Draft. Merge только после явного разрешения пользователя и успешного CI финального head.

Все этапы и ограничения сохранены непосредственно в удалённой ветке GitHub.
