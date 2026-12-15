# GeoSite RU Light

Компактная база доменных правил для **раздельной маршрутизации российских сервисов** с сохранением существующего покрытия России, Беларуси и Казахстана. Основное направление развития — поиск полезных доменов российских корпораций по актуальным корпоративным ASN из [Geoip-ru-server](https://github.com/SpeedeMiner/Geoip-ru-server). BY/KZ учитываются в discovery только как возможное присутствие этих корпораций, без самостоятельного национального discovery или отдельных VPN-контуров. Проект помогает направлять нужные сервисы напрямую, сохраняя возможность выбирать другой маршрут для остальных ресурсов. Это GeoSite, не GeoIP и не перечень блокировок. Действие DIRECT, PROXY или BLOCK задаёт конфигурация клиента, а не база.

Проект объединяет отобранные внешние источники и собственные исследования, но не переносит автоматически каждое новое правило из upstream. Изменения проходят проверку покрытия, точности и согласованных доказательств. RU — решение политики маршрутизации, а не доказательство юрисдикции, безопасности или доступности каждого сайта во всех сетях.

**Исторический rolling-срез (9 декабря 2026 UTC):** 4 543 правила RU, 44 BLOCK, 27 EPICGAMES, 18 категорий. R10.9 внедрён; [полный ручной live-цикл](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48339642959) success: 75/75 VPN-целей, 81/81 SHA-256 доставки, State обновлён. Auto-Promotion настроен на apply, полный ручной режим принудительно dry-run; допустимых правок нет. Последующие штатные schedule и [точное production recovery 13 декабря](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/49134008623) подтверждены: origin уже совпадал, повторная доставка 81/81 и completion успешны. Это доказательство наблюдавшегося сценария, не всех fault paths. Текущий State хранится в schema 3 (логическая daily schema 2). Номерной [v11.21](https://github.com/SpeedeMiner/Geosite-ru-light/releases/tag/v11.21) — отдельный исторический снимок: 4 619 правил RU. См. [паспорт проекта](docs/project-passport.md) и [журнал приёмки](docs/audit/progress.md).

Go — основной язык: новая прикладная логика на Go, действующий Python заменяется небольшими функциональными группами с проверкой эквивалентности и удалением заменённого кода после исчезновения потребителей. YAML и минимальный shell остаются для оркестрации. [Единый план развития и правила продолжения](docs/development-plan.md).

## Что отличает проект

- **Контролируемое покрытие.** Выбранные положительные категории, 17 компактных корней зон и отдельный service root sber; глобальные com/net/org не включаются целиком. Утверждённые exact hosts защищены от поглощения широким суффиксом. Habr и 4PDA исключены из RU, как и отдельно проверенные retired/parked/unregistered правила. BLOCK и 16 категорий Hydra отделены от RU.
- **Собственные данные.** Точечные API, кабинеты, CDN, ЭДО, банки, государственные и инфраструктурные сервисы. Текущие сигналы: corporate CT/SAN, GeoIP CORE, согласованный VPN evidence, документированная потребность DIRECT. Целевой ASN-first поиск использует корпоративный inventory upstream и привязанные префиксы, без собственной ручной копии ASN; shared hosting и география сами по себе не дают DIRECT. Доступность сама по себе не разрешает добавление; анонимный HTTPS не доказывает работоспособность входа или оплаты.
- **Ежедневная проверка и накопление evidence.** Без суточной квоты: до 160 целей за один запуск (8 батчей, максимум 4 одновременно); два различных проверенных российских ASN, uTLS и здоровые pre/post canary. UNKNOWN проверяются ротацией, а не весь DAT ежедневно.
- **Защита релиза.** Семантическое сравнение с rolling и независимым floor, строгие typed approvals, защищённые категории и ограниченное автоматическое применение точных правил. Неутверждённые кандидаты остаются исследованием. Воспроизводимые входы, golden assertions для DAT/SRS/MRS и round-trip SRS/MRS, 81 проверка доставки при публикации.

```mermaid
flowchart TD
    A["Внешние входы и локальная политика"] --> B["Сборка и семантический gate"]
    B --> C["Одобренный DAT и производные форматы"]
    B --> D["Исследовательские кандидаты"]
    D --> E["Corporate audit и VPN uTLS"]
    E --> F["Quarantine и receipts"]
    F --> G["Auto-Promotion: строгая валидация"]
    G -->|Допустимые точные правки| B
    C --> H["GitHub Releases и CDN"]
```

Схема показывает концепцию, не точный порядок jobs. [Архитектура и режимы](docs/architecture.md) · [Политика RU и источники](docs/routing-policy.md) · [Auto-Promotion](docs/auto-promotion.md).

## Собственный вклад и источники RU

P0 (12 декабря 2026): VPNyasha исключён из активного набора в связи с [инцидентом #129](https://github.com/SpeedeMiner/Geosite-ru-light/issues/129). Девять активных загрузок (2 Tier-1 + 7 Tier-2), отдельное дерево v2fly; замены источника нет. Инцидентная строка lost=0 была выводом синтетического теста, а не измерением. Независимая проверка PR выявила восемь эффективных потерь RU (Steam/Valve), явно разрешённых владельцем для rolling и floor v11.5; остальные категории не изменяются. Приёмка требует независимого CI. Ниже — исторический срез 8 декабря, не актуальное измерение девяти входов.

**1 686 правил (37,11%) теряют покрытие при исключении local/ru.txt** при неизменных остальных входах и политике. Из них 1 575 точных и 111 суффиксных. Отдельно действуют 18 обязательных компактных корней. Сумма этих непересекающихся показателей — 1 704 (37,51%); это не измерение полной доли происхождения и не предел вклада собственной политики.

| Источник | Уникальная потеря при отключении | Доля от 4 543 RU |
| --- | ---: | ---: |
| [Local RU](local/ru.txt) | 1 686 | 37,11% |
| [Runetfreedom](https://github.com/runetfreedom/russia-blocked-geosite) | 142 | 3,13% |
| [Hydra RU](https://github.com/hydraponique/roscomvpn-geosite) | 3 | 0,07% |
| [GrimBird](https://github.com/GrimbirdUsers/ru-routing-dat) | 32 | 0,70% |
| [mvrvntn](https://github.com/mvrvntn/routing) | 54 | 1,19% |
| [Yularzhi](https://github.com/Yularzhi/geosite_russia) | 10 | 0,22% |
| [VPNyasha](https://github.com/vpnyasha/geosite) | 8 | 0,18% |
| [Kirill](https://github.com/kirilllavrov/RU-domain-list-for-whitelist) | 1 | 0,02% |
| [Davoyan](https://github.com/Davoyan/mihomo-rule-sets) | 126 | 2,77% |
| [w1zardz](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling) | 40 | 0,88% |
| [Kyoresuas](https://github.com/kyoresuas/ru-direct) | 4 | 0,09% |
| v2fly, прямая экстракция | 0 | 0,00% |
| DigneZzZ, неактивный | 0 | 0,00% |

Метод leave-one-source-out: контрольный DAT CI совпал побайтно с rolling SHA, затем входы исключались по одному. Доли не складываются в 100%, не показывают число сайтов или трафик и не равны first-source attribution. v2fly также определяет селекцию категорий, поэтому нулевой вклад прямой экстракции не означает ненужность дерева. Hydra здесь измеряется только по RU. DigneZzZ не входил в 10 активных загружаемых источников на дату этого измерения. Подтверждение: [отчёт CI](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47991274949/artifacts/16137001935), [методика и сохранённые результаты](docs/audit/stage-2-policy-sources-attribution.md). Исторические цифры v11.21 доступны в [README того среза](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/README.md#вклад-источников-в-ru--исторический-срез-v1121).

## Скачать и подключить

| Назначение | Файл |
| --- | --- |
| Xray / V2Ray, Light | [`geosite_RU.dat` из latest-optimized](https://github.com/SpeedeMiner/Geosite-ru-light/releases/download/latest-optimized/geosite_RU.dat) |
| sing-box, `RU` | [`geosite_RU.srs`](https://raw.githubusercontent.com/SpeedeMiner/Geosite-ru-light/release/geosite_RU.srs) |
| sing-box, `BLOCK` | [`geosite_BLOCK.srs`](https://raw.githubusercontent.com/SpeedeMiner/Geosite-ru-light/release/geosite_BLOCK.srs) |
| sing-box, отдельные категории Hydra | [Все SRS в ветке release](https://github.com/SpeedeMiner/Geosite-ru-light/tree/release) |
| mihomo, `RU` | [`geosite_RU.mrs`](https://raw.githubusercontent.com/SpeedeMiner/Geosite-ru-light/release/geosite_RU.mrs) · [jsDelivr](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_RU.mrs) |
| mihomo, `BLOCK` | [`geosite_BLOCK.mrs`](https://raw.githubusercontent.com/SpeedeMiner/Geosite-ru-light/release/geosite_BLOCK.mrs) · [jsDelivr](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_BLOCK.mrs) |
| mihomo, отдельные категории Hydra | [Все MRS в ветке release](https://github.com/SpeedeMiner/Geosite-ru-light/tree/release) |
| GeoSite Server, только `RU` | [Отдельная серверная сборка](https://github.com/SpeedeMiner/Geosite-ru-server/releases) |
| Проверка SHA-256 | [DAT](https://github.com/SpeedeMiner/Geosite-ru-light/releases/download/latest-optimized/geosite_RU.dat.sha256sum) · [все SRS](https://github.com/SpeedeMiner/Geosite-ru-light/releases/download/latest-optimized/geosite_srs.sha256sum) · [`geosite_mrs.sha256sum`](https://github.com/SpeedeMiner/Geosite-ru-light/releases/download/latest-optimized/geosite_mrs.sha256sum) ([raw](https://raw.githubusercontent.com/SpeedeMiner/Geosite-ru-light/release/geosite_mrs.sha256sum) · [jsDelivr](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_mrs.sha256sum)) |

Для фиксированной конфигурации используйте [номерные релизы](https://github.com/SpeedeMiner/Geosite-ru-light/releases). Плавающий `latest-optimized` и ветка `release` обновляются после проверок, в том числе по ежедневному расписанию 00:00 UTC (05:00 UTC+5); фактическое время запуска может отличаться, публикация live требует свежих входов. Неутверждённые новые правила отправляются на ручную проверку. Имена `weekly-*`, `weekly_*` и input `full_weekly_run` исторические и сохраняются для совместимости: полный ручной режим повторяет daily-цикл с принудительным promotion dry-run, а не запускает отдельный недельный цикл. Незавершённая транзакция восстанавливается через `recovery_transaction`, без новой сборки. [Режимы и ограничения](docs/architecture.md). В ветке CDN доступны DAT, SRS, MRS и манифест MRS. Все контрольные суммы хранятся в GitHub Releases. Если jsDelivr ещё отдаёт старый кеш, используйте GitHub Release или файл по SHA коммита ветки `release` и проверьте хэш.

### Xray / V2Ray

Если файл сохранён под именем `geosite_RU.dat` в каталоге ресурсов Xray, используйте `ext:geosite_RU.dat:ru` и `ext:geosite_RU.dat:block`. Например, элемент `routing.rules` для RU:

```json
{
  "type": "field",
  "domain": ["ext:geosite_RU.dat:ru"],
  "outboundTag": "direct"
}
```

Тег `direct` должен соответствовать существующему outbound. Если база установлена именно как стандартный `geosite.dat`, применяются `geosite:ru` и `geosite:block`. Не заменяйте стандартную базу без проверки остальных используемых категорий. Для BLOCK или специальных категорий задайте отдельные правила с нужным приоритетом. См. [синтаксис маршрутизации Xray](https://xtls.github.io/ru/config/routing.html). Сам файл DAT не назначает выходы. Доступны также [DAT через jsDelivr](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_RU.dat) и [RU SRS через jsDelivr](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_RU.srs).

### Пример для sing-box

Добавьте элемент в массив `route.rule_set`:

```json
{
  "type": "remote",
  "tag": "geosite-ru",
  "format": "binary",
  "url": "https://raw.githubusercontent.com/SpeedeMiner/Geosite-ru-light/release/geosite_RU.srs"
}
```

Укажите этот тег в `route.rules[].rule_set` и назначьте нужное действие. См. [документацию rule-set sing-box](https://sing-box.sagernet.org/configuration/rule-set/). SRS публикуются в бинарном формате v1. Точное правило DAT становится `domain`, суффикс — `domain_suffix`. Сами наборы не задают `DIRECT`, `PROXY` или блокировку. Если используете `BLOCK` и отдельные категории как исключения из `RU`, расположите их правила раньше `RU`.

### Повторная сборка SRS из DAT

На Linux x86-64 из корня репозитория, с пустой папкой для результата:

```sh
bash tools/build_geosite_srs.sh --dat /path/to/geosite_RU.dat --output-dir srs
(cd srs && sha256sum --check --strict geosite_srs.sha256sum)
```


### mihomo

```yaml
rule-providers:
  geosite-ru:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/SpeedeMiner/Geosite-ru-light/release/geosite_RU.mrs
    path: ./rules/geosite_RU.mrs
    interval: 86400

rules:
  - RULE-SET,geosite-ru,DIRECT
```

Направление `DIRECT` в примере задаёт конфигурация, а не сам набор. См. [документацию mihomo rule-providers](https://wiki.metacubex.one/ru/config/rule-providers/). Для
`BLOCK` и категорий Hydra используйте отдельные провайдеры с соответствующими
именами файлов. Если они должны иметь приоритет над `RU`, поставьте их
правила раньше.

Пересборка из готового DAT на Linux x86-64 использует закреплённый
официальный mihomo и проверяет точные домены и суффиксы после декомпиляции.

```sh
bash tools/build_geosite_mrs.sh --dat /path/to/geosite_RU.dat --output-dir mrs
(cd mrs && sha256sum --check --strict geosite_mrs.sha256sum)
```

Для офлайн-сборки и сверки с опубликованными байтами см.
[воспроизводимую сборку MRS](docs/reproducible-build.md#reproduce-mihomo-mrs-offline).

## Документация

| Раздел | Назначение |
| --- | --- |
| [Паспорт](docs/project-passport.md) | Текущий проверенный срез, категории, SHA, история |
| [Политика RU и источники](docs/routing-policy.md) | Типы правил, селекция, trust, атрибуция |
| [Архитектура](docs/architecture.md) | CI/CD, режимы, jobs и защитные условия |
| [VPN и uTLS](docs/weekly-vpn-review.md) | План, admission, trust, классификация |
| [Auto-Promotion](docs/auto-promotion.md) | State, proof, caps и транзакция |
| [Эксплуатационный runbook](docs/operations.md) | Диагностика, pause, ручные режимы и восстановление |
| [Воспроизводимая сборка](docs/reproducible-build.md) · [Recovery](docs/release-recovery.md) | Форматы, archive и numbered rollback |
| [Аудит и история](docs/audit/progress.md) · [Модернизация](docs/pipeline-modernization.md) | Доказательства и исторические исследования |

### Incident #129 — durable locked input storage (proposed)

P0 PR #133 was merged at `b8d3936bf0edffec623ec68ed1c8dd2de453df4a`; [production run 49002509693](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/49002509693) published and independently verified 81/81 downloads. This is an isolated source-retirement operational factor, not a comparable pre/post Contour 3 measurement. P1/P2 proposes extension of the existing verified archive with public content-addressed Release storage (`locked-inputs-cas`) and structured diagnostics; see `docs/reproducible-build.md` and `docs/operations.md`. The owner selected same-repository Release assets; CI acceptance and post-merge seed/readback remain distinct prerequisites. No change to live freshness, semantic gates, transaction/ACTIVE policy, or benchmark methodology is authorized by this note.
