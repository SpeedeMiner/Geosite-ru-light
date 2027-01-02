<p align="center">
  <a href="https://github.com/SpeedeMiner/Geoip-ru-server">🌐 GeoIP</a> ·
  <strong>🌐 GeoSite</strong> ·
  <a href="https://github.com/SpeedeMiner/RU-Speede-VPN">Готовая маршрутизация</a>
</p>

<p align="center">
  <a href="https://github.com/SpeedeMiner/Geosite-ru-light/releases"><img alt="GitHub Release Downloads" src="https://img.shields.io/github/downloads/SpeedeMiner/Geosite-ru-light/total?label=release%20downloads"></a>
  <a href="https://www.jsdelivr.com/package/gh/SpeedeMiner/Geosite-ru-light"><img alt="jsDelivr hits" src="https://img.shields.io/jsdelivr/gh/hm/SpeedeMiner/Geosite-ru-light"></a>
  <a href="https://github.com/SpeedeMiner/Geosite-ru-light/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/SpeedeMiner/Geosite-ru-light"></a>
  <img alt="Pure Go" src="https://img.shields.io/badge/Pure-Go-00ADD8?logo=go&logoColor=white">
  <img alt="Happ" src="https://img.shields.io/badge/client-Happ-blue">
  <img alt="v2rayN" src="https://img.shields.io/badge/client-v2rayN-blue">
  <img alt="sing--box / Hiddify" src="https://img.shields.io/badge/client-sing--box%20%2F%20Hiddify-blue">
  <img alt="Mihomo / FlClash" src="https://img.shields.io/badge/client-Mihomo%20%2F%20FlClash-blue">
</p>

# GeoSite RU Light

Компактная Pure-Go база `geosite_RU.dat` и готовые наборы `.srs` для sing-box и `.mrs` для mihomo. Используйте их для раздельной маршрутизации российских сервисов в Happ, v2rayN, Hiddify, FlClash и других совместимых клиентах.

## 📥 Форматы и скачивание

| Формат и клиенты | GitHub Release | jsDelivr CDN |
| --- | --- | --- |
| `geosite_RU.dat` · V2Ray / Xray / Happ / v2rayN | [Скачать DAT](https://github.com/SpeedeMiner/Geosite-ru-light/releases/download/latest-optimized/geosite_RU.dat) | [Скачать DAT](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_RU.dat) |
| 🔶 Mihomo `.mrs` | [Файлы ветки release](https://github.com/SpeedeMiner/Geosite-ru-light/tree/release) | `https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_{КАТЕГОРИЯ}.mrs` · [RU](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_RU.mrs) · [BLOCK](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_BLOCK.mrs) |
| 🟣 sing-box `.srs` | [Файлы ветки release](https://github.com/SpeedeMiner/Geosite-ru-light/tree/release) | `https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_{КАТЕГОРИЯ}.srs` · [RU](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_RU.srs) · [BLOCK](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_BLOCK.srs) |

Прямой доступ к файлам через GitHub raw: `https://raw.githubusercontent.com/SpeedeMiner/Geosite-ru-light/release/geosite_{КАТЕГОРИЯ}.{mrs|srs}`. Контрольные суммы: [DAT](https://github.com/SpeedeMiner/Geosite-ru-light/releases/download/latest-optimized/geosite_RU.dat.sha256sum) · [SRS](https://github.com/SpeedeMiner/Geosite-ru-light/releases/download/latest-optimized/geosite_srs.sha256sum) · [MRS](https://github.com/SpeedeMiner/Geosite-ru-light/releases/download/latest-optimized/geosite_mrs.sha256sum).

## 📋 Категории

| Группа | Категория | Содержимое | Пример маршрута |
| --- | --- | --- | --- |
| 🇷🇺 Россия | `ru` | Российские домены, банки, госсервисы, корпоративные API и CDN; сохранено покрытие РФ/РБ/КЗ, без Habr и 4PDA | `direct` |
| 🌍 Сервисы | `apple` | Apple сервисы; исправление push и экономия трафика | `direct` |
| 🌍 Сервисы | `microsoft` | Microsoft сервисы | `direct` |
| 🌍 Сервисы | `google-play` | Google Play | `proxy` |
| 🌍 Сервисы | `google-deepmind` | Google DeepMind / AI | `proxy` |
| 🌍 Сервисы | `github` | GitHub | `proxy` |
| 🌍 Сервисы | `telegram` | Telegram | `proxy` |
| 🌍 Сервисы | `youtube` | YouTube | `proxy` |
| 🌍 Сервисы | `twitch` | Основные домены Twitch | `direct` |
| 🌍 Сервисы | `twitch-ads` | Реклама и плеер Twitch | `proxy` |
| 🌍 Сервисы | `pinterest` | Pinterest | `direct` / по конфигурации |
| 🎮 Игры | `steam` | Steam; экономия трафика и низкий пинг | `direct` |
| 🎮 Игры | `epicgames` | Epic Games Store | `direct` |
| 🎮 Игры | `riot` | Riot Games (LoL, Valorant) | `direct` |
| 🎮 Игры | `escapefromtarkov` | Escape from Tarkov | `direct` |
| 🎮 Игры | `faceit` | FaceIT | `direct` |
| 🛡️ Блокировка и телеметрия | `block` | Локальный список трекеров, рекламы и IP-чекеров | `block` |
| 🛡️ Блокировка и телеметрия | `win-spy` | Телеметрия Windows | `block` |

Набор сам не выбирает маршрут: `DIRECT`, `PROXY` или `BLOCK` задаются правилами клиента. Готовые конфигурации есть в [RU-Speede-VPN](https://github.com/SpeedeMiner/RU-Speede-VPN). Основные домены Twitch вынесены в `twitch`, чтобы их можно было направить напрямую; рекламу и плеер при необходимости направляйте отдельным правилом `twitch-ads` через proxy.

## 🛠 Примеры подключения

### Xray / V2Ray / Happ / v2rayN

Положите `geosite_RU.dat` рядом с ресурсами клиента и укажите нужную категорию:

```json
{
  "type": "field",
  "domain": ["ext:geosite_RU.dat:ru"],
  "outboundTag": "direct"
}
```

Для BLOCK используйте `ext:geosite_RU.dat:block`. Замените тег `direct` на существующий outbound. Если база подключена под стандартным именем `geosite.dat`, используйте `geosite:ru` и `geosite:block`.

### sing-box / Hiddify

```json
{
  "type": "remote",
  "tag": "geosite-ru",
  "format": "binary",
  "url": "https://raw.githubusercontent.com/SpeedeMiner/Geosite-ru-light/release/geosite_RU.srs"
}
```

Добавьте тег `geosite-ru` в `route.rules[].rule_set` и задайте действие в конфигурации.

### Mihomo / FlClash / Clash Verge Rev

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

## 🔧 Сборка, проверки и обновления

Проект собирается на Pure Go (`go 1.26.10`); CI запускает `go test -race ./...`. Ежедневный pipeline запускается по расписанию 01:17 UTC / 06:17 UTC+5, проверяет семантический gate и доставку 80 артефактов (43 в GitHub Release и 37 через CDN). Выполнены этапы 1–4 автоматизации (`#289`–`#296`): 7-цикловый автоматический аудит явных RU-правил, быстрое удаление подтверждённых заглушек истечения срока и закрытых сервисов с четырьмя предохранителями, 6-уровневый приоритет источников discovery ([Geoip-ru-server](https://github.com/SpeedeMiner/Geoip-ru-server), официальные API, CT/TLS SAN, HTML/CSP, RuStore, CrUX/Tranco и внешние списки) с автоочисткой и дедупликацией очереди, перенос решений сверх суточных лимитов до 7 UTC-суток и самовосстановление после сбоев публикации. Режимы `AUTOPROMOTION_MODE` и `AUTOPARKING_MODE` управляются через Repository Variables (`vars.*`). Новые правила проходят проверку до публикации.

| Документ | Описание |
| --- | --- |
| [Паспорт проекта](docs/project-passport.md) | Проверенный срез, категории и релизные данные |
| [Политика маршрутизации](docs/routing-policy.md) | Типы правил и источники RU |
| [Архитектура](docs/architecture.md) | Pipeline и защитные условия |
| [Еженедельный VPN-review](docs/weekly-vpn-review.md) | Admission, evidence и классификация |
| [Поиск и разбор кандидатов](docs/passive-candidate-discovery.md) | Приоритеты источников, triage очереди и защита от повторного импорта |
| [Auto-Promotion](docs/auto-promotion.md) | Валидация и транзакции |
| [Эксплуатация](docs/operations.md) | Диагностика и восстановление |
| [Воспроизводимая сборка](docs/reproducible-build.md) | Форматы и offline build |
| [План разработки](docs/development-plan.md) | Направление проекта и правила продолжения |

<details>
<summary>Инженерные детали: источники, схема и пересборка SRS/MRS</summary>

### Вклад источников RU

Опубликованное измерение относится к историческому срезу 8 декабря, не к текущей доле происхождения. Метод leave-one-source-out сравнивает результат после исключения каждого источника при неизменных остальных входах.

| Источник | Уникальная потеря при исключении | Доля от 4 543 RU |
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

Показатели не складываются в 100% и не измеряют число сайтов или трафик. Подробности метода и ограничения — в [аудите источников](docs/audit/stage-2-policy-sources-attribution.md); текущий срез и артефакты — в [паспорте](docs/project-passport.md).

### Схема pipeline

```mermaid
flowchart TD
    A[Внешние входы и локальная политика] --> B[Сборка и семантический gate]
    B --> C[Одобренный DAT и производные форматы]
    B --> D[Исследовательские кандидаты]
    D --> E[Corporate audit и VPN uTLS]
    E --> F[Quarantine и receipts]
    F --> G[Auto-Promotion: строгая валидация]
    G -->|Допустимые точные правки| B
    C --> H[GitHub Releases и CDN]
```

### Пересборка производных форматов

На Linux x86-64 SRS собирается из DAT:

```sh
bash tools/build_geosite_srs.sh --dat /path/to/geosite_RU.dat --output-dir srs
(cd srs && sha256sum --check --strict geosite_srs.sha256sum)
```

MRS собирается закреплённой версией mihomo; скрипт проверяет точные домены и суффиксы после декомпиляции:

```sh
bash tools/build_geosite_mrs.sh --dat /path/to/geosite_RU.dat --output-dir mrs
(cd mrs && sha256sum --check --strict geosite_mrs.sha256sum)
```

Подробности offline-сборки — в [руководстве по воспроизводимой сборке](docs/reproducible-build.md).
</details>

## 🔗 Связанные проекты

- [SpeedeMiner/RU-Speede-VPN](https://github.com/SpeedeMiner/RU-Speede-VPN) — готовые конфигурации маршрутизации.
- [SpeedeMiner/Geoip-ru-server](https://github.com/SpeedeMiner/Geoip-ru-server) — IP-диапазоны и корпоративные ASN РФ.
- [SpeedeMiner/Geosite-ru-server](https://github.com/SpeedeMiner/Geosite-ru-server/releases) — серверная сборка только для `RU`.

<!-- README is UTF-8, LF. -->
