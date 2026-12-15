# Журнал аудита Geosite-ru-light

## Production R10.9 — подтверждение публикации и полного ручного цикла (9 декабря 2026 UTC)

**Актуальный статус:** R10.9 внедрён; регрессия публикации закрыта; полный live-цикл вручную подтверждён. Окончательная приёмка atomic production apply/recovery остаётся открытой. Это не доказательство нового schedule или реального изменения правил через atomic CAS.

- PR [#114](https://github.com/SpeedeMiner/Geosite-ru-light/pull/114) merged `cbdbbafc12f3fc827043e275d047d2bc644c1806`; [#115](https://github.com/SpeedeMiner/Geosite-ru-light/pull/115) merged `3d874c36cd031595dda17aa37b24cb15cd9a03c3`; [#116](https://github.com/SpeedeMiner/Geosite-ru-light/pull/116) merged `93a12f74063e2237c6299c1ce2e3371e1c678e20`. Все финальные PR CI success; первоначальная ошибка устаревшего теста и отдельный YAML launcher исправлены.
- [Регрессия](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48335752111) на GitHub: skipped recovery → successful build/publish/post-publish/assert-chain. [Production push](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48337475483) подтвердил ALLOWED=true, IDENTICAL=false, publish/post-publish/publication-check success и 81/81 SHA-256. Locked reports опубликованы, DAT не изменился. [Повторный push](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48339184891) подтвердил verified no-op: ALLOWED=true, IDENTICAL=true, publish/post-publish skipped, publication-check success. [Launcher](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48339184708) success; повторно не запускать.
- [Полный ручной live cycle](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48339642959), workflow_dispatch, exact source `93a12f74063e2237c6299c1ce2e3371e1c678e20`, success. Build 15:42:11Z → promotion завершён 15:54:52Z (761 s, от начала build; не полное wall time от создания). 329 Python tests, live freshness true, semantic gate passed, zero delta across 18 categories. Publish, post-publish, publication-check, corporate audit, weekly review, VPN kit/plan, 4 shards, collect, quarantine, auto-promotion success; recovery и schedule-alert skipped штатно. 75/75 hosts с двумя verified distinct RU ASN, skipped=0, integrity_errors=0. 27 новых/27 pending research, 40 candidates, 35 archived, 67 deferred в плане. Quarantine 74 newly recorded cycles, 250 tracked; [State](https://github.com/SpeedeMiner/Geosite-ru-light/tree/d5b07001b7179ba5a0e46a1f84a9cd11b25ee425) schema 2, commit `d5b07001b7179ba5a0e46a1f84a9cd11b25ee425`, файл data/domain-verification-state.json. Configured apply, effective dry-run; no eligible changes, no promotion refs written. [Promotion artifact](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48339642959/artifacts/16305140111), [quarantine receipt](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48339642959/artifacts/16305170028), [source observations](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48339642959/artifacts/16303820487).
- Rolling ID 397106518, source `93a12f74063e2237c6299c1ce2e3371e1c678e20`, 43 assets, DAT 113036 bytes SHA `ba098e91e33193ebb248a195f1fea7362662e45ad6ae8d3ac716fddc8e98b108`. Delivery job 148434347489: 81/81 real downloads. Release branch `32ee1093eb5e009cbd707786c5285c3785133cb4` unchanged. Live reports restored live-input digests categories `b611de68981206a0dc23f354d1bc0fa0a651fbde56ebd97f463ed7ef86967db2`, new_sources `3dcafd481a87f1aaac230d1ec5d418cbf8fa277918b67764fe85a7df6605dd9b`. Locked hashes differ legitimately (v2fly transtelecom removed and w1zardz changed); no DAT change. 157/157 is historical pre-fix evidence only, not a fresh 157-check of this run.
- ACTIVE, transaction and completion refs absent at post-run check. No post-rollout schedule; full manual always forces dry-run. Do not manufacture eligible changes or a production fault for acceptance. Remaining: first actual schedule recovery disposition and full cycle; actual eligible atomic apply and completion, or explicitly defer capability proof until eligible evidence exists. Recovery not exercised in production; schema 3 remains deferred. 761 s manual vs 367 s pre-rollout schedule is not controlled benchmark; locked paired benchmark -36.07% is separate. Do not claim production speedup from these timings.
- Open historical PRs #72/#60/#46/#45 unchanged. Documentation only; no new source-lock, rule or State modifications by this documentation update.

---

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

## Историческая точка продолжения — R10.9 до merge, 9 декабря 2026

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


### Production rollout and first push acceptance — 9 December 2026

**PR #114 merged, production acceptance remains incomplete.** Final integration head `fbf2899a2578df985c399b09343bffd6722d7b71`: 4/4 SUCCESS (48322309972, 48322309927, 48322309996, 48322309983), 326 tests. Authorized merge with expected head, preserving history: `cbdbbafc12f3fc827043e275d047d2bc644c1806`. [Rollout comment](https://github.com/SpeedeMiner/Geosite-ru-light/pull/114#issuecomment-7554203901).

- [First production push 48323656321](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48323656321) SUCCESS, API interval 14:25:28Z–14:27:03Z = 95 s. [Build 148372719397](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48323656321/job/148372719397): 326 tests in 34.758 s, Go tests, DAT/SRS/MRS round-trip, semantic gate PASS, 18 categories with zero added/lost coverage; RU 4543 (1575 exact, 2968 suffix), BLOCK 44, configured apply. Locked-input push, not live schedule. Recovery, publish, post-publish, VPN and auto-promotion skipped.
- **Fresh actual current delivery:** reran only the existing contents-read verification job from exact lab commit `9fe21b9a0f5139b406c35ff2b8592b1088f303a8` (no new refs/PR or production writes). [Run 48315535741 attempt 2 / job 148376920340](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48315535741/job/148376920340) SUCCESS, 14:31:20Z: 43/43 Release, 38/38 pinned Raw, 38/38 pinned CDN, 38/38 floating CDN, all first attempt, stable before/after release snapshot. 157/157 real downloads, including 81/81 for current released assets. Not a simulated delivery test, not proof of the new candidate publication or future convergence.
- Release 397106518, tag `e281cb8529f845fec6aeb9e698ae310038610b68`, raw release `32ee1093eb5e009cbd707786c5285c3785133cb4`, State `b82d7d6912b47fc86d413d1eecdc8e8306227496` unchanged; DAT `ba098e91e33193ebb248a195f1fea7362662e45ad6ae8d3ac716fddc8e98b108`.
- **New publication discrepancy (investigate, do not claim validated no-op):** downloaded actual [approved bundle artifact 16296481362](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48323656321/artifacts/16296481362). ZIP SHA-256 `705a50d62858e12447c5bbe4e927aa1f577622013246d6432d21273dc5d6919e` matches API; seal `cb1dc576fb96d093e13bf6d550499ba042fec4117bd2bee7687538d26d47ae9a` matches build log, all 43 archived files match seal. Compared all 43 full SHA-256 values to current rolling release metadata: 41/43 identical; all 38 runtime/CDN files identical; only geosite_RU_categories.txt (candidate a8c0e1a5ccbbc7b59f01f4649476b20b347142807179563e0281d62cc69ae163 vs release b611de68981206a0dc23f354d1bc0fa0a651fbde56ebd97f463ed7ef86967db2) and geosite_RU_new_sources.txt (candidate 020258cc7886547d80f58d282e077d3bb697414d440b2abe6fc548bf582db31f vs release 3dcafd481a87f1aaac230d1ec5d418cbf8fa277918b67764fe85a7df6605dd9b) differ. Identity check returned success as a step but no explicit 'No-op delivery check: 81/81' log; artifact upload succeeded (conditional on identical != true), publish job unexpectedly skipped. Current delivery is intact; precise downstream skip cause not established; do not call this full candidate no-op or force publication. Investigate actual job condition/output propagation and report differences without weakening checks.
- No post-merge schedule yet. ACTIVE absent, transaction and completion refs empty, production idle (queued/in_progress/waiting/pending/requested each 0). No production atomic apply or recovery exercised. Do not compare 95 s push against 367 s historical full schedule as equivalent work. Await first actual schedule, live VPN/State/auto-promotion/recovery disposition and full pipeline wall time; retain open historical PRs until acceptance.
- Journal-only update after fresh idle/ACTIVE checks. No other repository, domain lists, production release or policy changes. This documentation commit is not a new code candidate.



### R10.9 publication guard regression — proposed fix (2026-12-09)

Run 48323656321 built an approved 43-file bundle but skipped publish. The two changed reports are input-dependent: live vs locked category selection (transtelecom) and w1zardz source delta; runtime bytes are identical. Do not normalize away these differences or update the input lock merely to hide them. The new skipped recovery ancestor can suppress jobs with implicit success() despite a successful build. Explicit !cancelled() plus direct result checks restore the publication, post-publish, review and quarantine lanes. The semantic gate emits explicit false for its four intentional block paths. Publication requires explicit false identity; a read-only publication-check rejects unexplained skip, absent outputs or incomplete delivery and gates auto-promotion. Existing legitimate blocked research and verified no-op remain eligible for the existing independently gated promotion lane. The PR-only synthetic workflow verifies skipped recovery -> build -> publish -> delivery without production writes. No change to source selection, rules, State, 43+38 hash contract or release assets. CI and production acceptance pending.

### Production publication and live dispatch evidence — 9 December 2026

- Publication guard fixes #115/#116 followed #114. Original push 48323656321 remains SUCCESS but its skipped publication was not a verified no-op. Subsequent [full manual dispatch 48339642959](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48339642959) at 93a12f74063e2237c6299c1ce2e3371e1c678e20 SUCCESS, 15 successful jobs, recovery and schedule-alert skipped. Publish, post-publish, publication-check, corporate audit, weekly review, VPN kit/plan, four measurement shards, collect, quarantine and auto-promotion all successful. API interval 2026-12-09T15:42:08Z–2026-12-09T15:54:53Z, 765 s; manual full dispatch, not comparable as a штатный schedule to 367 s baseline.
- [Post-publish job 148434347489](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48339642959/job/148434347489): 15:47:44Z actual 81/81 downloads matched sealed SHA-256. [Independent read-only run 48315535741 attempt 3, job 148506718323](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48315535741/job/148506718323): 17:22:49Z actual 157/157 (43 Release, 38 pinned Raw, 38 pinned CDN, 38 floating CDN), no failed entries. Release ID 397106518, tag 93a12f74063e2237c6299c1ce2e3371e1c678e20, raw release 32ee1093eb5e009cbd707786c5285c3785133cb4. This is evidence after publication, not the earlier baseline; no new download performed in this monitoring pass.
- [Quarantine job 148439252495](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48339642959/job/148439252495): 74 newly recorded cycles, 250 tracked; persisted State d5b07001b7179ba5a0e46a1f84a9cd11b25ee425; receipt SHA256 7cdc6ca9d55289ffabbba10b3378908da64f3e70a3f029f4b5b8349164b08755. [Auto-promotion job 148439485683](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48339642959/job/148439485683): effective dry-run, no eligible changes, no refs written. Not evidence of actual apply.
- At 19:22 UTC main 433850c1c455e16c2e841792e8233177a19dd87c, State/release/tag unchanged from above, ACTIVE absent, all five production queue/status queries zero. Latest actual schedule still 48268629337 before merge. Production acceptance remains open pending first actual schedule, effective apply/no-op, recovery disposition and comparable wall time. No production fault injection or emergency recovery exercised. Historical PRs retained. Documentation-only update after idle guard.


### First scheduled production run — 10 December 2026

- [Schedule 48548118254](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48548118254), main `e14e21a8a2d7e5ffde6a2a1b8c291a3069194f07`, 12:41:00–12:49:39 UTC, FAILURE, 519 s vs previous successful 367 s (+152 s, +41.4%; unequal outcomes, not a controlled benchmark).
- Build, publish, post-publish and publication-check successful. Post-publish job 149159419039 reported actual 81/81 sealed SHA-256 downloads (43 Release + 38 floating CDN). Independent pinned Raw/CDN recheck not performed in this pass. Rolling release ID 397106518, tag latest-optimized at e14e21a8a2d7e5ffde6a2a1b8c291a3069194f07, release branch 4c4fbad4394f19d4a544ee8fd4761bac24482493; metadata is not download evidence.
- Recovery job 149157584626 idle, not emergency recovery. VPN shards 1/3 successful, 0/2 failed; collect 149162529740 failed closed, quarantine, auto-promotion and metrics skipped. Shard 0 JSONDecodeError; shard 2 exhausted real attempt budget. No new apply/no-op receipt established. State remains d5b07001b7179ba5a0e46a1f84a9cd11b25ee425 (same as prior manual dispatch). No new production State update established.
- Before this documentation-only update: exact ACTIVE ref absent (404), matching promotion refs empty, queued/in_progress/waiting/pending/requested all zero. Acceptance remains open; no historical PR closures, no fault injection or gate changes. Await successful ordinary live VPN and State/promotion evidence.


### Independent delivery verification — 10 December 2026

- [Post-publish 149276435981](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48580918269/job/149276435981) at 15:32:21 UTC: actual 81/81 sealed SHA-256 downloads. [Read-only verify 149399161623](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48315535741/job/149399161623) at 18:23:03 UTC: actual 157/157, 43 Release + 38 pinned Raw + 38 pinned CDN + 38 floating CDN, zero failures. Release ID 397106518, tag ffedf348c0a28f1aa63d9f1850470c3c89651aa9, raw 4c4fbad4394f19d4a544ee8fd4761bac24482493. On 11 December 00:22 UTC API refs match this snapshot; no fresh downloads in this pass.
- Latest push 48588568576 SUCCESS (179 s); no newer schedule than failed 48548118254. State d5b07001b7179ba5a0e46a1f84a9cd11b25ee425 unchanged. Exact ACTIVE 404, transaction refs empty, all five Actions queue statuses zero before documentation update. Acceptance remains open pending successful ordinary live VPN, State and effective apply/no-op receipts. No emergency recovery tested; historical PRs retained.

### 2026-12-12 — Incident #129, P0 source retirement

Implementation in isolated `fix/retire-vpnyasha-source`: remove VPNyasha only, retain the other nine lock rows and v2fly, preserve all gate/production guards. Incident attribution recorded lost=0/added=0, typed_identical=true, protected=true; this is not the new PR's semantic proof. Passive CI acceptance pending. Contour 3 methodology and historical measurements unchanged; label pre/post retirement separately. Paired 10 vs 9: NOT COMPARABLE (exact original retired input availability unproven and source sets differ).


### 2026-12-12 — Incident #129 / P0 Stage 2.5 (owner Variant B, preflight)

Owner approved removal of exactly eight redundant RU suffixes: `steamcdn-a.akamaihd.net`, `steamcontent.com`, `steamgames.com`, `steampowered.com`, `steamserver.net`, `steamstatic.com`, `steamusercontent.com`, `valve.net`, provided the independent v11.5 floor does not conflict. STEAM must retain coverage; expected RU 4543 → 4536 (eight losses, one already-covered raw suffix `test.steampowered.com`, left untouched). Previous candidate DAT SHA-256 `6ab8313b7cd398eedc3c1b47d65225b6d24b1ac02e1a25ee2e30b84f19660046`; new format hashes require actual CI. Golden RU assertions contain none of these eight; approved RU manifest contains none. No policy authorization implemented until exact floor preflight. PR-only diagnostic uses the existing hash-verified floor; the strict gate remains unchanged. If floor conflicts, stop, keep DRAFT.

Correction to incident attribution: build job [150649536829](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48979729442/job/150649536829) emitted the zero-loss rows at 13:29:09 UTC **inside** `python3 -m unittest discover -s tools -p 'test_*.py'` (532 tests, OK, one skipped at 13:29:11). `tools/test_source_attribution.py::test_parallel_isolated_outputs_and_sequential_equivalence` mocks `parse_dat` with identical synthetic categories and the Go comparator with lost=0; both real attribution steps were skipped by event guards. This is not production source attribution and is not evidence of a bug in the ablation algorithm. Stage C backlog: distinguish fixture logs from actual receipts/steps in incident diagnostics. No attribution code change needed in P0 on this evidence.

Contour 3 (11–18 Dec UTC+5): source retirement and potential RU coverage change are isolated operational factors; keep pre/post labeled, no benchmark methodology or pins changed, no production writes, no merge.

### 2026-12-12 — Incident #129 / PR #133: final owner policy authorization

The owner explicitly approved the eight typed RU suffix losses against rolling and, where necessary, the independent v11.5 floor, superseding the Stage 2.5 condition. Run 48999599004 confirmed that all eight are present in both baselines; STEAM covers five, not all eight (missing steamcdn-a.akamaihd.net, steamstatic.com, valve.net). The owner requested no additional domain investigation. The ordinary gate now has an exact directional loss approval for those eight `domain:` rules only, using both original baselines; no floor tag/hash change, no Full/child/parent or unrelated loss approval, no STEAM/BLOCK change, no change to approved additions or Golden. `test.steampowered.com` is not included in the exception. The temporary PR diagnostic is removed. Full passive CI acceptance is required; no merge or production writes authorized.

### Incident #129 — durable locked input storage (proposed)

P0 PR #133 was merged at `b8d3936bf0edffec623ec68ed1c8dd2de453df4a`; [production run 49002509693](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/49002509693) published and independently verified 81/81 downloads. This is an isolated source-retirement operational factor, not a comparable pre/post Contour 3 measurement. P1/P2 proposes extension of the existing verified archive with public content-addressed Release storage (`locked-inputs-cas`) and structured diagnostics; see `docs/reproducible-build.md` and `docs/operations.md`. The owner selected same-repository Release assets; CI acceptance and post-merge seed/readback remain distinct prerequisites. No change to live freshness, semantic gates, transaction/ACTIVE policy, or benchmark methodology is authorized by this note.

### 2026-12-15 — discovery/scheduler hygiene (draft; benchmark freeze)

Base: `27b67f9591766e03b466d50dfe2ca1242fe1b8ac`. No production refs, State, release, schedule or policy changes are authorized before the December 11–18 benchmark ends.

- Run [49282869497](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/49282869497): REST confirms `pull_request`, bot actor, `action_required`, head `auto/weekly-ru-candidates`, and zero jobs. The P2.1 workflow's base-branch filter admitted the event before its feature-head job guard. The exact approval-policy reason is not exposed by these responses.
- Retire the branch-specific P2.1 and P1.4 acceptance workflows: their target PRs [#125](https://github.com/SpeedeMiner/Geosite-ru-light/pull/125), [#123](https://github.com/SpeedeMiner/Geosite-ru-light/pull/123), [#124](https://github.com/SpeedeMiner/Geosite-ru-light/pull/124) are merged. Retain replay programs, fixtures, and ordinary unit tests. P2.1 historical two-runner artifact transport evidence: [48523316114](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48523316114); add a local ZIP round-trip of that replay to ordinary passive CI. The writer allowlist still enumerates every surviving workflow.
- Same-day scheduler membership is an explicit persisted safety contract, not an accidental filter: augment intersects with `daily_plan.candidates`; State rejects expansion and tests require it. Do not remove it or infer unused attempts from successful receipts. A safe refill needs durable accounting for prior planned/attempted targets, including interrupted runs; this remains unresolved. No scheduler behavior changed in this commit.
- Corporate candidate intake intentionally requires priority and independently recognized SAN/seed or validated CORE evidence; weak graph signals alone must not acquire promotion authority. The exact weak-candidate replay, backlog handling and production pipeline acceptance remain open. No synthetic result is claimed as live evidence.
