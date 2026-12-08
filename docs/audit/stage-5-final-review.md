# Этап 5 — финальная проверка документации

Аудит [Draft PR #71](https://github.com/SpeedeMiner/Geosite-ru-light/pull/71), baseline main `e281cb8529f845fec6aeb9e698ae310038610b68`, предыдущий head `7c711ffaf4c62d4000b859c1f92fc9219ff371df`. Цель — проверка документации, не изменение политики. Аудит завершён с явно указанными ограничениями проверки. Не переводить PR из Draft и не сливать без отдельного разрешения. Финальный CI нового head должен быть green перед merge.

## 1. Независимая сверка

Снова прочитаны все 20 изменённых Markdown-файлов, сравнение base...head, полное дерево Git, актуальные source lock, local/approved/review lists, workflow, VPN/probe settings, format CLI, recovery scripts/registry и реальные существующие логи. Повторных live VPN, attribution, production apply, публикации или ручного полного build не запускалось.

| Проверка | Результат |
| --- | --- |
| Source lock | 10 активных загружаемых входов, отдельно v2fly; LKG TTL 21 день |
| Local / approved | 1734 (1575 full + 159 domain) / 1642 (1575 full + 67 domain) |
| Review | 276: 60 reject, 51 hold, 165 confirmed; traffic candidates 0 |
| Rolling | 4543 RU, 18 категорий; DAT 113036 bytes, SHA-256 ba098e91e33193ebb248a195f1fea7362662e45ad6ae8d3ac716fddc8e98b108 |
| SRS / MRS | 30277 / 32449 bytes, digests совпадают с паспортом |
| Numbered | v11.21 SHA 9ba9b99c015a131f813b376ff4aa55ee1ae6fcd62b12c946e52dfb8889294801; registry v11.5–v11.20 |
| State | 215: 192 quarantined, 12 active, 7 ready promotion, 1 ready exclusion, 3 promoted; cycle Dec8 UTC |
| Attribution | сохранённый locked CI: local loss 1686/4543 = 37.11%; +18 independent compact roots = 1704/4543 = 37.51%; individual source percentages сверены арифметически; не provenance partition |
| Workflow | cron daily; strict P0.2 guards, 6/10/16 VPN limits, 40+40/80, 2 ASNs, canary 3/5; 2 daily positive cycles / 20h, 4 archive cycles / 27d, cap 50/20 |
| Distribution | release metadata 43 assets, release branch 32ee1093eb5e009cbd707786c5285c3785133cb4: 38 blobs; [existing delivery log](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48030688359/job/147355505350) 81/81 |

## 2. Проверка ссылок, примеров и диаграмм

- До финальной правки проверено 146 относительных Markdown-ссылок в 20 файлах по полному дереву, отсутствующих целей нет; 7 относительных heading anchors сопоставлены с заголовками. 148 occurrences pinned code/document links в audit reports проверены по tree; исторические README/passport/VPN доступны на baseline. 40 code line-anchor occurrences в 16 файлах сопоставлены с исходными line counts; исправлено 8 диапазонов, выходивших за конец файла. Номера строк в текстовых пояснениях не являются Markdown anchors.
- GitHub API подтвердил все 10 upstream repositories, v2fly, пять связанных repositories, rolling/numbered releases, наличие нужных DAT/SRS/MRS/checksums в release assets/branch, referenced production/PR runs и открытые архивные PR. Raw/CDN URL shapes сопоставлены с существующими release branch paths, actual bytes подтверждены сохранённым 81/81 log; новый сетевой download всех файлов не выполнялся. Artifact 16137001935 ранее извлечён на этапе 2, может истечь; не выдавать URL за долговечный архив.
- Проверены публичные первичные инструкции [Xray routing](https://xtls.github.io/ru/config/routing.html), [sing-box rule-set](https://sing-box.sagernet.org/configuration/rule-set/), [mihomo providers](https://wiki.metacubex.one/ru/config/rule-providers/). Исправлено использование custom DAT через ext:geosite_RU.dat:ru, а geosite:ru оставлено только для default geosite.dat. Примеры — части клиентских конфигураций, не готовые полные профили. JSON parsed 2/2 (включая добавленный Xray), YAML parsed 1/1; Bash -n 14/14 исходных shell fences. Inline SRS offline CLI сопоставлен с argparse; команды с placeholder paths не выполнялись. GH CLI flags reviewed, gh в локальной среде отсутствует; live client validation не проведена.
- 5 Mermaid flowcharts, 58 edges: статическая проверка простого flowchart grammar, объявлений узлов и edges; labels quoted, уточнены реальные DAG dependencies, read-only PR и противоречивый complete evidence. Mermaid compiler в среде отсутствует, попытка получить pinned renderer не удалась; browser/GitHub rendering не подтверждён. Это оставшаяся ручная визуальная проверка, не утверждение об успешно выполненном рендере.
- Три исторических CA URL (gu-st.ru, ct.tlscc.ru, pasw.ru) не удалось открыть веб-инструментом; не объявлены мёртвыми, оставлены как исторические ссылки с примечанием. Historical run references в plain text и старые внешние evidence links не заменены новыми фактами без доказательств. Полный HTTP reachability каждого исторического URL из каждой сети не гарантируется.

## 3. Финальные исправления

| ID | Изменение |
| --- | --- |
| F01 | README: custom Xray DAT ext:file:tag; JSON example; ссылки на официальные client docs |
| F02 | README/runbook: DAT golden и SRS/MRS round-trip не смешиваются |
| F03 | Architecture Mermaid: добавлены прямые needs edges, schedule-alert обозначен отдельно |
| F04 | VPN Mermaid: complete contradictory evidence может сбросить streak; PR read-only, а не запись state |
| F05 | Auto-Promotion Mermaid: dry-run branch без rule/state write |
| F06 | Reproducible: число файлов определяется trusted lock, исторические checkout могут отличаться; точный offline SRS CLI |
| F07 | Operations: различены run attempt и shard в именах artifacts |
| F08 | Pinned source anchors: corrected bounds; UTC boundary Dec9 explicitly UTC, not local midnight |
| F09 | Russian CA: historical reference reachability limitation отмечена без изменения trust pin |

## 4. Матрица выполнения

| Требование | Статус |
| --- | --- |
| D01–D02, D10, D15 | README/passport dated rolling 4543, apply/no-op, numbered separate, concept |
| D03, D08–D09, D14 | daily workflow/mode matrix, current UTC, history notices |
| D04–D06 | state streak/registry/actual first apply documented |
| D07, D12 | current VPN/uTLS admission, P0 budget, historical canary notes |
| D11, S01, S10 | locked attribution and limitations, separate historical metrics |
| D13 | numbered registry, replay, formats, publish-only boundaries |
| S02–S05, S07 | 10 sources + v2fly, typed rules, compact policy, IDN limitation, scoped exclusions |
| S06, S08–S09 | DIRECT reasons, freshness/live gate, corporate evidence |
| T01–T08 | operational limitations and separate code followups, not implemented as production fixes |

All 15 D and 10 S addressed in docs, all 8 T retained as technical observations. T01 live manual verification not performed; T02 receipt binding, T03 non-atomic recovery, T04 arbitrary IDN equivalence, T05 historical branch asymmetry, T06 alert scope, T07 legacy names, T08 external wrapper assurance remain; no new demonstrated critical incident. Additional recovery observation: v11.21 not in registry; future reviewed data PR if needed.

## 5. CI and safety

| Run | Status checked |
| --- | --- |
| [48143453782](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48143453782) | Stage 1 success |
| [48144623612](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48144623612) | Stage 2 success |
| [48146284955](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48146284955) | Stage 3 success |
| [48147623800](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48147623800) | Stage 4 success; build/corporate success, publish/post/VPN/quarantine/auto skipped |
| [Stage 4 build log](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48147623800/job/147765789437) | 180 Python tests, 74+74+74 golden, DAT sha256 equals rolling |
| Final stage 5 | Check exact new head's automatic PR CI in [Checks](https://github.com/SpeedeMiner/Geosite-ru-light/pull/71/checks); cannot infer result from earlier green run |

Read-only current baseline before commit: main `e281cb8529f845fec6aeb9e698ae310038610b68`, state `27681088c073ec6f018919c1748d0a0f8350da27`, rolling DAT unchanged. Complete diff limited to README.md and docs Markdown. Historical 40 studies and four evidence attachments untouched; six historical/technical docs original body preserved plus notices/clarification. No production change, no manual apply or publish; no VPN label or merge. Final review after CI: confirm exact head, docs-only diff and unchanged main/state/release where no independent schedule intervened; visual Mermaid review and inaccessible historical URLs remain limitations. No unqualified claim of end-to-end client test or full network link audit.

## 6. Результат

Documentation audit complete within stated static/CI evidence scope. The branch is ready for final human review; not an authorization to merge, and not a declaration that all technical hardening work is done. See [progress](progress.md).
