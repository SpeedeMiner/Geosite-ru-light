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


---

## Актуальная точка продолжения — R10.9, 9 декабря 2026

**Статус: разработка R1–R10.9 и изолированные испытания завершены; production-внедрение не выполнено.** Этот раздел актуальнее исторической записи об архитектурном аудите PR #71 выше; не изменяет статус и назначение того PR.

- Репозиторий: [SpeedeMiner/Geosite-ru-light](https://github.com/SpeedeMiner/Geosite-ru-light).
- Единый интеграционный [PR #114](https://github.com/SpeedeMiner/Geosite-ru-light/pull/114), ветка `integration/r10-recovery-faults`, Draft, open, mergeable.
- Последний проверенный **кодовый** head до этой записи: `e0d6b61cae45ccf87e8b167252827b95095fbdd2`. На момент проверки 233 коммита впереди main, 0 позади, 112 изменённых файлов. Эта запись изменяет только Markdown; новый head и его CI проверять отдельно.
- Main: `3aeef354ea9aae7c06753e77b4c286132fc1d096`; State (`automation/domain-verification-state`): `b82d7d6912b47fc86d413d1eecdc8e8306227496`; release: `32ee1093eb5e009cbd707786c5285c3785133cb4` (снимок перед записью).
- ACTIVE отсутствовал, временные refs журналов и CDN удалены, выполняющихся main runs не обнаружено. Снимок не заменяет проверку перед внедрением.
- [Подробный отчёт R10.9](code-pipeline-r10-9-recovery-faults.md), [журнал транзакций](../promotion-transaction-journal.md), [результаты benchmark](benchmark-r10-7-2026-12-09.json), финальный раздел описания PR #114. Ранние промежуточные статусы в отчётах исторические.

### Что сделано

| Направление | Результат |
|---|---|
| R1–R4 | Изоляция CI и production concurrency; recovery registry; строгая привязка VPN evidence и State; Git-backed неизменяемый журнал, ACTIVE, атомарные CAS main/State, квитанция завершения и автоматическое восстановление по расписанию из точного архива. |
| R5–R8 | Точные входные fingerprints и повторное использование, параллельная атрибуция/форматы, общий герметичный VPN toolkit и offline wheels, сбалансированные shards, строгие transport guards, совместимые State readers и bounded registry retry, индексы исключений и projection, strict candidate gate. Миграция State schema 3 намеренно не включена. |
| R9–R10 | Независимые watchdog/incident diagnostics/source-lock proposals; интеграция R1–R9, измерения производительности, проверки точных переходов и fault injection. |
| Производительность | 10 парных измерений на идентичных locked inputs: p50 28.338 → 18.117 с (−36.07%, 1.564×); p95 28.495 → 18.329 с. Это измеренная часть сборки, не полный live VPN/scheduled cycle. |
| Парковочные домены | Для xn--90aifd0az.shop и xn--h1ao.site подтверждены HTTP EXPIRED_SIGNAL на apex и www и RDAP registered. Добавлены IPv4 DNS fallback, диагностический HTTP, bounded RDAP retry, отдельная альтернатива по двум независимым TLD referrals и двум заглушкам для двух ранее проверенных IDN. Альтернативный путь покрыт регрессией, не понадобился в финальном сетевом запуске. Автоматическое исключение/правила регистрации не изменены; бизнес.shop уже исключён в main. |
| VPN toolkit | Скачивание точного artifact ID, ограниченные retries 5/15 с, очистка частичного результата, merge-multiple для корректного корня распаковки, обязательная проверка seal и offline установка. |

### CI последнего кодового head — 4/4 SUCCESS

- [Build + corporate audit + offline VPN toolkit](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48319549887): 326 Python tests, 58.238 s, DAT/SRS/MRS validation, seal и offline установка успешны. Реальные VPN-сеансы, recovery, publish, auto-promotion пропущены в PR.
- [Parking + expiry follow-up](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48319549879): SUCCESS.
- [Schedule watchdog](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48319550256): SUCCESS.
- [Source lock proposal](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48319549870): SUCCESS.

### Реальные удалённые испытания и границы доказательств

| Испытание | Результат |
|---|---|
| [Atomic transport](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48312712804) | Реальные изолированные refs GitHub: создание, неверный lease без частичного обновления, корректный повтор, удаление — PASS. |
| [Remote journal replay](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48317054555) | 6/6 PASS: создание журнала/ACTIVE, восстановление 43 файлов и seal в чистом репозитории, атомарное применение refs, сохранение ACTIVE при моделируемой 80/81, завершение при моделируемой 81/81, повторное подтверждение и cleanup. Доставка моделировалась; Git операции реальны. |
| [Draft release/CDN lab](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48313078297) | Реальный черновик с синтетическими файлами восстановлен 43/43 и повторно проверен; плавающий CDN 37/38 после 555 с. Лабораторный run FAILURE, не считать успешной CDN recovery. Черновик и scratch ref удалены. |
| [Purge diagnosis](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48318465723) | HTTP 200, finished, CF/FY true, но floating URL остался старым; pinned raw/CDN новые. Cache-Control max-age=604800, s-maxage=43200. Нельзя гарантировать мгновенную сходимость. |
| [Current production read-only baseline](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48315535741) | 157/157: Release 43, pinned Raw 38, pinned CDN 38, floating @release 38. Rolling release ID 397106518, tag e281cb8529f845fec6aeb9e698ae310038610b68, стабильный snapshot. Это не доказательство полного production recovery. |

При повторном восстановлении не перезаписывать уже корректный origin, не запускать новую сборку или VPN, восстанавливать строго сохранённый bundle. ACTIVE остаётся до подтверждения всех 43 Release + 38 floating CDN хешей. Успешный purge, pinned URL или неполная доставка не заменяют этот gate. Никакого sequential fallback, ручного снятия ACTIVE либо force rollback при неопределённом состоянии.

### Что осталось — порядок продолжения

1. Получить явное разрешение на production-внедрение. Текущий режим `AUTOPROMOTION_MODE=apply` подтверждён логом build job 148358017845 (PR effective dry-run). Слияние меняет production workflow; при последующем schedule возможны реальные записи. Не изменять режим без отдельного указания.
2. Перед merge повторно проверить актуальный head #114 и все четыре CI именно этого head (включая этот docs-only commit), отсутствие конфликтов, актуальные main/State/release/tag, незавершённые и ожидающие production runs, ACTIVE, rulesets/branch protections и доступные права Actions-токена. В предыдущем снимке main/State/release protected=false и rulesets=[]; детальный protection API вернул 403, фактические права production Actions-токена не доказаны. Не выдавать права на scratch refs за права на production.
3. Только после разрешения и проверки условий вывести из Draft и влить **только #114** в main, с expected head SHA, не вливать по отдельности пересекающиеся #73–113. Не удалять исторические ветки до подтверждения результата. Не трогать отдельные PR #45, #46, #60 и аудит #71, сторонние репозитории, включая GeoIP.
4. Проверить новый main SHA, push CI, штатную публикацию/отсутствие ненужной публикации, rolling tag и полный delivery 43+38. При возможности повторить read-only 157 проверок каналов. Не перезаписывать нумерованные релизы вне утверждённого процесса.
5. Проверить первый штатный schedule (ежедневно 00:00 UTC / 05:00 UTC+5 по интеграционному workflow), результаты реального VPN, State/квитанции и auto-promotion, длительность полного конвейера. Не симулировать production-отказ путём повреждения действующих файлов. Если CDN задержан, сохранить ACTIVE и использовать штатный exact recovery; не снижать контроль SHA-256.
6. После подтверждения production проверить покрытие исторических PR #73–113 и закрыть только действительно заменённые PR с ссылкой на #114; сохранить архивы/лабораторные ветки для воспроизводимости до отдельного решения. #72 — исходный аудит, не закрывать механически. Обновить этот журнал фактическими SHA, CI и результатом внедрения.
7. Открытые остаточные риски: сходимость jsDelivr без гарантий; фактические права production token; полное реальное end-to-end recovery и длительность live VPN не испытаны; State schema 3 migration отложена; ambiguous/corrupt transactions fail closed. Не вводить новый ручной gate для штатных циклов, не менять доменные списки или политику ради зелёного CI.

**Точка остановки:** R10.9 готов к рассмотрению внедрения, не к утверждению успешного production. PR #114 остаётся Draft; main, State, release и текущий релиз этой записью не меняются. Не повторять уже подтверждённые лабораторные тесты без новых дефектов или изменения кода.


### Production preflight — 9 декабря 2026, продолжение

Владелец явно разрешил merge только после успешного прохождения условий внедрения. Повторных лабораторных испытаний и production-записей не выполнялось.

- Проверен head PR #114 `328ea6c2a5d060529696b80f2f7107d5f4058eed`: open, Draft, mergeable, 234 commits, 113 files; последний commit меняет только этот журнал.
- На проверенном head [source-lock](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48321562863) и [watchdog](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48321562878) SUCCESS; [build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48321562938) и [parking](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48321562879) IN_PROGRESS при последнем запросе. Не заменять их CI предыдущего кодового head.
- Main `3aeef354ea9aae7c06753e77b4c286132fc1d096`, State `b82d7d6912b47fc86d413d1eecdc8e8306227496`, release `32ee1093eb5e009cbd707786c5285c3785133cb4` совпадают с предыдущим снимком. ACTIVE отсутствует (exact ref 404, matching refs []); main runs queued/in_progress/waiting/pending/requested — 0 в каждой выборке. Rulesets []; все три production branch protected=false. Детальный protection API — 403; Actions repository workflow permissions endpoint недоступен через интеграцию.
- Rolling release ID 397106518, 43 assets, tag `e281cb8529f845fec6aeb9e698ae310038610b68`, DAT digest `ba098e91e33193ebb248a195f1fea7362662e45ad6ae8d3ac716fddc8e98b108` — совпадают с baseline; новых 81 скачиваний не выполнялось.
- Реальные production logs: [State job 148183539289](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48268629337/job/148183539289) — GITHUB_TOKEN Contents: write и Persisted quarantine commit b82d7d6912b47fc86d413d1eecdc8e8306227496; [auto-promotion 148183718872](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48268629337/job/148183718872) — Contents: write, PullRequests: write, configured apply; [historical apply 146624640290](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47817025970/job/146624640290) — actual release push, 81/81 delivery, applied commit ac6687bfbb556def08cd96569cb39cad886406db (overall run failed on VPN). Это подтверждает исторические production write lanes, но не атомарный CAS новых production refs и не будущие настройки токена.
- Предыдущий штатный schedule [48268629337](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48268629337) SUCCESS; API created 09:14:04Z / updated 09:20:11Z, интервал 367 секунд (6:07), это reference полного run до внедрения, не чистое CPU-время.
- Решение: PR остаётся Draft; merge не выполнен из-за незавершённого CI точного head. Эта запись снова изменяет только Markdown: перед merge проверить новый фактический head, его CI, refs, ACTIVE, production idle и актуальные ограничения. Не обходить gates и не закрывать #73–113 до production acceptance. Никаких изменений других PR, доменных списков, State, release или main.

