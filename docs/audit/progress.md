# Журнал аудита Geosite-ru-light

Этот файл — восстановленная точка продолжения после прерванной облачной задачи Codex; оригинальный неопубликованный журнал недоступен. Рабочая ветка `docs/current-architecture-audit`, основана на `e281cb8529f845fec6aeb9e698ae310038610b68`. Статус: этап 1 завершён; PR должен оставаться Draft. Следующий этап: 2.

## Источники истины и сохранённые результаты

- [Отчёт этапа 1](stage-1-inventory.md): полный реестр 51 Markdown и 4 приложений, структурная инвентаризация, 15 первичных расхождений, план дальнейшей работы.
- Main `e281cb8529f845fec6aeb9e698ae310038610b68`, state `27681088c073ec6f018919c1748d0a0f8350da27` (215 строк, schema 2, cycle 2026-12-08).
- [Последний подтверждённый schedule](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48030688359) — success; 74/74 VPN, auto-promotion apply/no-op, delivery 81/81, 180 Python и 222 golden; RU 4543, BLOCK 44, EPICGAMES 27, 18 категорий.
- Rolling DAT `ba098e91e33193ebb248a195f1fea7362662e45ad6ae8d3ac716fddc8e98b108`, numbered v11.21. Срезы не заменяют новые факты при изменении main.
- Исторический apply: [47817025970](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47817025970), job применил и доставил 3 full rules, весь run failure (VPN), [commit ac6687b](https://github.com/SpeedeMiner/Geosite-ru-light/commit/ac6687bfbb556def08cd96569cb39cad886406db).
- Codex по сообщению пользователя: 2795 только внешние, 1686 только локальные, 44 пересечения, 18 компактные; оригинальные данные/методика не найдены. Не считать независимо верифицированной атрибуцией. [Существующий CI artifact](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47991274949/artifacts/16137001935) — попытаться прочитать прежде чем пересчитывать.

## Выполнение

| Этап | Статус | Результат |
|---|---|---|
| 1. Инвентаризация | DONE | Ветки/PR, все Markdown получены и классифицированы, рабочие расхождения зафиксированы |
| 2. Концепция и источники | NEXT | Реальный source lock и selector, routing policy, attribution evidence, own contribution |
| 3. Архитектура | TODO | Полный code audit workflow, VPN/uTLS, quarantine, auto-promotion, release gate/recovery |
| 4. Документация | TODO | Обновить README, passport и профильные документы; сохранить историю |
| 5. Финальная проверка | TODO | Links/examples, полный docs-only diff, CI и отчёт; оставить Draft |

## Точка продолжения

1. Проверить head рабочей ветки, Draft PR и изменение main/state/release (read-only).
2. Прочитать отчёт этапа 1, не повторять инвентаризацию 51 файла без причины.
3. На этапе 2 изучить tools/ru-geosite-filter/, data/geosite-inputs.lock.json, tools/locked_geosite_inputs.py, tools/fetch_geosite_sources.py, tools/audit_source_attribution.py, tools/audit_live_source_attribution.sh, local и policy/exclusions выборочно. Прочитать существующие source-attribution artifacts, если доступны; задокументировать недоступность и не выдавать предварительные числа за измерение.
4. Сохранить отчёт этапа 2 и обновить журнал отдельным коммитом **в удалённой ветке GitHub**; проверить head и содержимое PR. Затем этап 3. Не делать единовременно все этапы.
5. Не запускать production apply, VPN, повторную доставку и полную пересборку ради этапов 1–4. GitHub PR CI может стартовать штатно, не добавлять label vpn-live-test.
6. Запрещены изменения production code, workflows, lists, data, state, receipts, release/config, PR60/46/45. Только документация; кодовые проблемы — отдельные findings. Merge только после явного разрешения пользователя и зелёного финального CI.

Историю и доказательства хранить в GitHub, а не только в контексте агента. После каждого этапа обновлять этот журнал с указанием новых файлов и источников доказательств, нерешённых вопросов и ограничений. Не считать этап сохранённым до проверки удалённого commit/ref.
