<p align="center">
  <a href="https://github.com/SpeedeMiner/Geoip-ru-server">🌎 GeoIP</a> ·
  <strong>🌐 GeoSite</strong> ·
  <a href="https://github.com/SpeedeMiner/RU-Speede-VPN">⚡ RU-Speede-VPN</a>
</p>

<p align="center">
  <a href="https://github.com/SpeedeMiner/Geosite-ru-light/releases"><img alt="GitHub Release Downloads" src="https://img.shields.io/github/downloads/SpeedeMiner/Geosite-ru-light/total?label=release%20downloads"></a>
  <a href="https://www.jsdelivr.com/package/gh/SpeedeMiner/Geosite-ru-light"><img alt="jsDelivr hits" src="https://img.shields.io/jsdelivr/gh/hm/SpeedeMiner/Geosite-ru-light"></a>
  <a href="https://github.com/SpeedeMiner/Geosite-ru-light/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/SpeedeMiner/Geosite-ru-light"></a>
  <img alt="Pure Go" src="https://img.shields.io/badge/Pure-Go-00ADD8?logo=go&logoColor=white">
  <img alt="18 categories" src="https://img.shields.io/badge/categories-18-10B981">
  <img alt="Happ & v2rayN" src="https://img.shields.io/badge/Happ%20%2F%20v2rayN-DAT-2563EB">
  <img alt="sing-box" src="https://img.shields.io/badge/sing--box-SRS-475569">
  <img alt="Mihomo" src="https://img.shields.io/badge/Mihomo-MRS-0EA5E9">
</p>

<h1 align="center">🌐 GeoSite RU Light</h1>

<p align="center">
  Компактная и очищенная от мусора Pure-Go база доменных правил (<strong>18 категорий</strong>) в форматах <code>geosite_RU.dat</code>, <code>.srs</code> (sing-box) и <code>.mrs</code> (Mihomo) для раздельной маршрутизации российских сервисов.<br>
  <em>Если нужны готовые профили маршрутизации «под ключ» — смотрите <a href="https://github.com/SpeedeMiner/RU-Speede-VPN"><strong>RU-Speede-VPN</strong></a>.</em>
</p>

<p align="center">
  <a href="#форматы-и-скачивание">Скачать</a> ·
  <a href="#преимущества">Преимущества</a> ·
  <a href="#категории">Категории</a> ·
  <a href="#примеры-подключения">Примеры подключения</a> ·
  <a href="docs/project-passport.md">📚 Паспорт проекта</a>
</p>

## 📥 Форматы и скачивание

| Формат и клиенты | GitHub Release / Ветка | jsDelivr CDN | Контрольная сумма |
| --- | --- | --- | --- |
| <img src="assets/icons/xray.svg" width="22" height="22" align="absmiddle" alt="Xray"> <img src="assets/icons/happ.svg" width="22" height="22" align="absmiddle" alt="Happ"> `geosite_RU.dat` · Xray / V2Ray / Happ / v2rayN / v2rayNG | [Скачать DAT](https://github.com/SpeedeMiner/Geosite-ru-light/releases/download/latest-optimized/geosite_RU.dat) | [CDN](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_RU.dat) | [SHA-256](https://github.com/SpeedeMiner/Geosite-ru-light/releases/download/latest-optimized/geosite_RU.dat.sha256sum) |
| <img src="assets/icons/sing-box.svg" width="22" height="22" align="absmiddle" alt="sing-box"> **sing-box `.srs`** · по категориям | [Все SRS](https://github.com/SpeedeMiner/Geosite-ru-light/tree/release) | [RU](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_RU.srs) · [BLOCK](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_BLOCK.srs) | [SHA-256](https://github.com/SpeedeMiner/Geosite-ru-light/releases/download/latest-optimized/geosite_srs.sha256sum) |
| <img src="assets/icons/mihomo.svg" width="22" height="22" align="absmiddle" alt="Mihomo"> <img src="assets/icons/flclash.svg" width="22" height="22" align="absmiddle" alt="FlClash"> **Mihomo `.mrs`** · по категориям | [Все MRS](https://github.com/SpeedeMiner/Geosite-ru-light/tree/release) | [RU](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_RU.mrs) · [BLOCK](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_BLOCK.mrs) | [SHA-256](https://github.com/SpeedeMiner/Geosite-ru-light/releases/download/latest-optimized/geosite_mrs.sha256sum) |

> [!TIP]
> Шаблон прямой ссылки для любой категории из таблицы ниже:
> - **jsDelivr CDN:** `https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_{КАТЕГОРИЯ}.{srs|mrs}`
> - **GitHub Raw:** `https://raw.githubusercontent.com/SpeedeMiner/Geosite-ru-light/release/geosite_{КАТЕГОРИЯ}.{srs|mrs}`

## Преимущества

- ➕ **Точечное покрытие РФ/РБ/КЗ**: российские банки, госсервисы, ЭДО, корпоративные API и CDN без бездумного затягивания глобальных зон целиком
- ➕ **Только нужные 18 категорий**: всё, чего нет в роутинге, выпилено — база разгружает ядро от фильтрации мусора и лишних `include`-редиректов
- ➕ **6-уровневый поиск доменов**: corporate ASN из [Geoip-ru-server](https://github.com/SpeedeMiner/Geoip-ru-server), официальные API, CT/TLS SAN, HTML/CSP, RuStore, CrUX/Tranco и отобранные внешние списки с автодедупликацией
- ➖ **Чистота без ложных срабатываний**: Habr и 4PDA вынесены из `ru`; подтверждённые запаркованные, истёкшие и закрытые домены автоматически удаляются (7-цикловый аудит + 4 предохранителя)
- 🛡️ **Воспроизводимая Pure-Go сборка**: `go test -race`, строгий семантический gate, round-trip проверка `.srs`/`.mrs` и контроль SHA-256 всех 80 артефактов (GitHub Release + CDN)

## 📋 Категории

| Группа | Категория | Содержимое | Пример маршрута |
| --- | --- | --- | --- |
| 🇷🇺 **Россия** | `ru` | Российские домены, банки, госсервисы, корпоративные API и CDN (РФ/РБ/КЗ, без Habr и 4PDA) | 🟢 `direct` |
| 🌍 **Сервисы** | `apple` | Сервисы Apple — корректные push-уведомления и экономия трафика | 🟢 `direct` |
| 🌍 **Сервисы** | `microsoft` | Сервисы и обновления Microsoft | 🟢 `direct` |
| 🌍 **Сервисы** | `twitch` | Основные домены и видеопоток Twitch | 🟢 `direct` |
| 🌍 **Сервисы** | `pinterest` | Pinterest | 🟢 `direct` |
| 🌍 **Сервисы** | `google-play` | Google Play и сервисы Android | 🔵 `proxy` |
| 🌍 **Сервисы** | `google-deepmind` | Google DeepMind / AI | 🔵 `proxy` |
| 🌍 **Сервисы** | `github` | GitHub | 🔵 `proxy` |
| 🌍 **Сервисы** | `telegram` | Telegram | 🔵 `proxy` |
| 🌍 **Сервисы** | `youtube` | YouTube | 🔵 `proxy` |
| 🌍 **Сервисы** | `twitch-ads` | Реклама и плеер Twitch (отдельно от основного потока) | 🔵 `proxy` |
| 🎮 **Игры** | `steam` | Steam — низкий пинг и экономия трафика | 🟢 `direct` |
| 🎮 **Игры** | `epicgames` | Epic Games Store | 🟢 `direct` |
| 🎮 **Игры** | `riot` | Riot Games (LoL, Valorant) | 🟢 `direct` |
| 🎮 **Игры** | `escapefromtarkov` | Escape from Tarkov | 🟢 `direct` |
| 🎮 **Игры** | `faceit` | FaceIT | 🟢 `direct` |
| 🛡 **Блокировка** | `block` | Локальный список трекеров, рекламы и IP-чекеров | 🔴 `block` |
| 🛡 **Блокировка** | `win-spy` | Телеметрия и слежка Windows | 🔴 `block` |

> [!NOTE]
> Сама база не задаёт действие — `DIRECT`, `PROXY` или `BLOCK` назначаются правилами вашего клиента. Основные домены Twitch вынесены в `twitch`, а реклама и плеер — отдельно в `twitch-ads`, чтобы их можно было направить в разные выходы.

## 🛠 Примеры подключения

<details>
<summary><img src="assets/icons/xray.svg" width="20" height="20" align="absmiddle" alt="Xray"> <img src="assets/icons/happ.svg" width="20" height="20" align="absmiddle" alt="Happ"> <strong>Xray / V2Ray / Happ / v2rayN / v2rayNG</strong></summary>

Положите `geosite_RU.dat` рядом с ресурсами клиента и укажите нужную категорию (если база подключена как стандартный `geosite.dat`, используйте `geosite:ru` и `geosite:block`):

```json
{
  "type": "field",
  "domain": ["ext:geosite_RU.dat:ru"],
  "outboundTag": "direct"
}
```

</details>

<details>
<summary><img src="assets/icons/sing-box.svg" width="20" height="20" align="absmiddle" alt="sing-box"> <strong>sing-box</strong></summary>

Добавьте `rule_set` (можно использовать как GitHub Raw, так и jsDelivr CDN) и назначьте действие в `route.rules`:

```json
{
  "type": "remote",
  "tag": "geosite-ru",
  "format": "binary",
  "url": "https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_RU.srs"
}
```

</details>

<details>
<summary><img src="assets/icons/mihomo.svg" width="20" height="20" align="absmiddle" alt="Mihomo"> <img src="assets/icons/clash-verge.svg" width="20" height="20" align="absmiddle" alt="Clash Verge"> <strong>Mihomo / FlClash / Clash Verge Rev</strong></summary>

```yaml
rule-providers:
  geosite-ru:
    type: http
    behavior: domain
    format: mrs
    url: https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_RU.mrs
    path: ./rules/geosite_RU.mrs
    interval: 86400

rules:
  - RULE-SET,geosite-ru,DIRECT
```

</details>

<details>
<summary>⚙️ <strong>Инженерные детали, документация и пересборка SRS/MRS</strong></summary>

### Документация проекта

| Документ | Назначение |
| --- | --- |
| [Паспорт проекта](docs/project-passport.md) | Проверенный срез, категории и релизные данные |
| [Политика маршрутизации](docs/routing-policy.md) | Типы правил, селекция и источники `RU` |
| [Архитектура](docs/architecture.md) | Pipeline и защитные условия |
| [Еженедельный VPN-review](docs/weekly-vpn-review.md) | Admission, evidence и классификация |
| [Поиск кандидатов](docs/passive-candidate-discovery.md) | 6-уровневый приоритет источников и triage очереди |
| [Auto-Promotion](docs/auto-promotion.md) | Валидация и транзакции |
| [Эксплуатация](docs/operations.md) · [Воспроизводимая сборка](docs/reproducible-build.md) | Диагностика, восстановление и offline-сборка |

### Локальная пересборка SRS и MRS из DAT (Linux x86-64)

```sh
# Сборка SRS
bash tools/build_geosite_srs.sh --dat /path/to/geosite_RU.dat --output-dir srs
(cd srs && sha256sum --check --strict geosite_srs.sha256sum)

# Сборка MRS (закреплённая версия mihomo + декомпиляционная сверка)
bash tools/build_geosite_mrs.sh --dat /path/to/geosite_RU.dat --output-dir mrs
(cd mrs && sha256sum --check --strict geosite_mrs.sha256sum)
```

</details>

## 🔗 Связанные проекты

- [**RU-Speede-VPN**](https://github.com/SpeedeMiner/RU-Speede-VPN) — готовые конфиги роутинга, диплинки и профили для всех популярных клиентов
- [**Geoip-ru-server**](https://github.com/SpeedeMiner/Geoip-ru-server) — кастомные IPv4/IPv6-диапазоны и корпоративные ASN РФ (`geoip_RU.dat`, `.srs`, `.mrs`, `.txt`)
- [**Geosite-ru-server**](https://github.com/SpeedeMiner/Geosite-ru-server/releases) — отдельная серверная сборка только для `RU`

<p align="center">
  Ставь ⭐, чтобы не пропустить обновления списков!<br>
  Сделано с ❤️ к быстрому и стабильному интернету!
</p>

<!-- README is UTF-8, LF. -->
