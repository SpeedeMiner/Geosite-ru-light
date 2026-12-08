# Этап 4 — актуализация документации

Baseline main e281cb8529f845fec6aeb9e698ae310038610b68; PR #71 остаётся Draft. Использованы [инвентаризация](stage-1-inventory.md), [политика и атрибуция](stage-2-policy-sources-attribution.md), [архитектура](stage-3-architecture.md), исходные документы и повторная выборочная сверка CT/compiler/recovery registry. Не пересчитывались attribution или DAT, не инициировались VPN/apply.

| Документ | Изменение |
| --- | --- |
| [README](../../README.md) | Концепция, dated rolling, measured loss table, Mermaid, навигация; сохранены ссылки и клиентские примеры |
| [Паспорт](../project-passport.md) | Полная актуализация, hashes, state, rollout, related repos |
| [Routing policy](../routing-policy.md) | Новый: типы, compact, sources, scope, evidence и attribution |
| [Architecture](../architecture.md) | Новый: DAG, matrix, guards, gate, publication |
| [VPN](../weekly-vpn-review.md) | Действующий daily contract, CT, admission, uTLS, collector, Mermaid |
| [Auto-Promotion](../auto-promotion.md) | Новый: state, receipts, reasons, caps, transaction, Mermaid |
| [Operations](../operations.md) | Новый runbook: read-only checks, pause, manual, recovery, risks |
| [Reproducible build](../reproducible-build.md) / [Recovery](../release-recovery.md) | 10 inputs, daily, SRS/MRS, registry through v11.20, receipt limits, publish-only |
| Шесть исторических/тематических документов | Добавлены notices/links, исходное содержание сохранено |

## Матрица закрытия документационных замечаний

| IDs | Где устранено |
| --- | --- |
| D01,D02,D10,D15 | README, passport, дата и separate numbered vs rolling |
| D03,D08,D09,D14 | architecture, reproducible-build, modernization notice, operations |
| D04,D05,D06 | auto-promotion, passport, stage3 rollout notice |
| D07,D12 | weekly-vpn-review, canary/calibration notices |
| D11,S01,S10 | README, routing-policy, stage3 attribution notice; сохранённый stage2 evidence |
| D13 | release-recovery, reproducible-build, operations |
| S02,S03,S04,S05,S07 | routing-policy, README; T04 остаётся непроверенной общей IDN equivalence |
| S06,S08,S09 | auto-promotion, architecture, VPN, routing-policy |
| T01–T08 | operations, architecture, auto-promotion, VPN, routing-policy; риски не объявлены исправленными кодом |

Исторические 40 Markdown-исследований и 4 приложения из реестра этапа 1 не редактируются. Предыдущие версии README, паспорта, VPN доступны по immutable baseline links. Старые stage notes сохраняются с notices; текущие инструкции вынесены в новые документы, а не переписаны задним числом. Язык новых документов русский с code identifiers на английском; старые англоязычные runbooks сохранены.

## Ограничения и следующий этап

Проверены дополнительные параметры CT, pins sing-box 1.13.12/mihomo v1.19.27, registry v11.5–v11.20. Уточнено: v11.21 настроенный numbered tag, но отсутствует в registry; stage command не использовать для незарегистрированного релиза. Полноценная проверка всех внутренних/внешних links, Mermaid rendering, client examples, окончательный CI и дифф — этап 5. Не считать технические замечания T01–T08 исправленными production. Нет новой проверки wrapper, live manual или arbitrary IDNA equivalence. No production changes.
