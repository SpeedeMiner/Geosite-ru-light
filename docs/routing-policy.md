# Политика RU, источники и атрибуция

Действующая политика на main e281cb85. Источник истины: [filter](../tools/ru-geosite-filter/), [gate](../tools/geosite-delta/), [approved manifest](../data/v11-approved-effective-ru.txt). Изменять покрытие только отдельной проверенной правкой.

## Направление discovery

Приоритет развития — полезные домены российских корпораций, начиная с актуального корпоративного ASN inventory [Geoip-ru-server](https://github.com/SpeedeMiner/Geoip-ru-server), с привязкой к префиксам и политике CORE/shared. Не вести отдельный ручной ASN registry и не импортировать все ASN по стране регистрации. CT/SAN, first-party seeds и DNS — исследовательские сигналы, не доказательство DIRECT сами по себе. BY/KZ рассматриваются только как возможное присутствие российских корпораций; самостоятельное национальное discovery и отдельные VPN-контуры BY/KZ вне scope. Существующие compact roots и утверждённое покрытие не меняются. Реализация ASN inventory и ASN-driven discovery — отдельные следующие задачи [единого плана](development-plan.md).

## Семантика и scope

- domain: (RootDomain) — само имя и его потомки по границе DNS label; full: — ровно указанное имя. Positive text parser читает typed prefixes, но затем loadDomainList оставляет имена; окончательный Full выбирается по approved manifest. Внешние Full обычно превращаются в RootDomain, если не защищены exact policy. Добавление full в текст без соответствующего утверждения не гарантирует точность. BLOCK сохраняет типы, в том числе Clash DOMAIN как exact.
- 17 compact roots: ru, su, by, kz, xn--90ais, xn--80ao21a, xn--p1ai, moscow, tatar, xn--80adxhks, xn--p1acf, xn--d1acj3b, xn--c1avg, xn--j1aef, xn--80aswg, xn--80asehdb, yandex. Дополнительный sber — намеренный service root, не утверждение о DNS delegation. Глобальные com/net/org не компактируются.
- Trim/lower, syntax checks, comments/BOM, suffix/wildcard prefix removal, prune covered children, typed dedup и deterministic sort. v2fly extraction нормализует IDNA; общий Go filter приводит U-label к ACE существующим IDNA lookup перед typed dedup и применением approved policy. Неконвертируемый Unicode не допускается в DAT. Compact roots и explicit exclusions сохраняются. Эквивалентность в runtime зависит от нормализации DNS имени клиентом; экспорт проверяет сохранение канонических typed rules.
- Approved exact ancestors защищены: неподтверждённый root, поглощающий exact hosts, подавляется и отражается в suppressed-roots report; manifest не допускает конфликт approved root и exact. Не расширять scope из-за source Full conversion.
- Обязательные no-DIRECT subtrees habr.com и 4pda.to; reviewed retired (ICQ), parked, unregistered и IDN aliases в [ruretired](../internal/ruretired/) и [ruunregistered](../internal/ruunregistered/). stream.kick.com не должен покрываться даже родительским root. Generic reject — проверка exact host, не запрет всех потомков; HOLD требует review, confirmed — контроль наличия. Особые subtrees проверяют и покрывающие ancestors. Не удалять по одному DNS failure или parking heuristic.
- RU и BLOCK + 16 отдельных Hydra categories сохраняются раздельно. Hydra проходит отбор, conversion/pruning; локальный EPICGAMES дополняет выбранную категорию. Gate защищает typed non-RU coverage. Клиент сам назначает приоритет BLOCK/других исключений перед RU.

## Активные входы

- [Runetfreedom](https://github.com/runetfreedom/russia-blocked-geosite): Tier-1.
- [Hydra RU](https://github.com/hydraponique/roscomvpn-geosite): Tier-1.
- [GrimBird](https://github.com/GrimbirdUsers/ru-routing-dat): Tier-2.
- [mvrvntn](https://github.com/mvrvntn/routing): Tier-2.
- [Yularzhi](https://github.com/Yularzhi/geosite_russia): Tier-2.
- [Kirill](https://github.com/kirilllavrov/RU-domain-list-for-whitelist): Tier-2.
- [Davoyan](https://github.com/Davoyan/mihomo-rule-sets): Tier-2.
- [w1zardz](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling): Tier-2.
- [Kyoresuas](https://github.com/kyoresuas/ru-direct): Tier-2.

Полная селекция категорий и ревизий — [audit stage 2](audit/stage-2-policy-sources-attribution.md#2-инвентаризация-активных-источников), `geosite-delta category-graph` ([implementation](../internal/formats/category_graph.go)), [lock](../data/geosite-inputs.lock.json). Tier-1: Runetfreedom и Hydra, fail-closed при ошибке; Tier-2: остальные семь, разрешён проверенный LKG с TTL 21 день. Tier обозначает получение входа, не право добавлять домены. Locked inputs фиксируют размеры, ревизии, digests; live не изменяет lock. LKG блокирует обычную live publication. Отдельная locked promotion всё равно проходит независимый строгий gate.

v2fly tree выбирает category-ru, category-ip-geo-detect, *-ru и extras; исключает отрицательные категории, selective includes/неподходящие attributes. Прямая positive extraction дополняет local при сборке, но не считается собственным исследованием. v2fly private исключён, а Hydra/Yularzhi private выбран явно. DigneZzZ не активный источник: legacy slot пуст. Не путать положительные выборки с blocking feeds.

## Доказательства, а не источники импорта

На срезе `b8a837e7`: [External review](../data/v11-external-domain-review.tsv) 332 решения (60 reject, 63 hold, 209 confirmed), [approved manifest](../data/v11-approved-effective-ru.txt) 1633 typed entries (1487 full), [local/ru.txt](../local/ru.txt) 1885 entries. [Corporate seeds](../data/corporate_discovery_seeds.tsv), [Geoip-ru-server](https://github.com/SpeedeMiner/Geoip-ru-server) CORE, CT/SAN и [DIRECT traffic candidates](../data/auto-direct-traffic-candidates.tsv) дают основания для исследования. Последний список пуст на срезе. State и receipts — накопленная проверка, не отдельная domain feed. Four DIRECT reasons и eligibility описаны в [Auto-Promotion](auto-promotion.md). Не переносить IP-префиксы GeoIP в domain pool.

## Атрибуция

Историческое измерение десяти источников; VPNyasha не входит в текущие девять загрузок после P0 (инцидент #129, 12 декабря 2026). Значения таблицы не пересчитывались.

Срез 8 декабря 2026 UTC: 4543 RU, locked DAT `ba098e91e33193ebb248a195f1fea7362662e45ad6ae8d3ac716fddc8e98b108`. [CI artifact](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47991274949/artifacts/16137001935) контрольный DAT побайтно совпал с rolling, все 10 hashes совпали с lock.

| Вход | Unique coverage loss | Доля RU |
| --- | ---: | ---: |
| local | 1686 | 37,11% |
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
| v2fly direct extraction | 0 | 0,00% |
| digne (неактивный) | 0 | 0,00% |

1686 = 1575 full + 111 domain; плюс независимые 18 compact roots → 1704 (37,51%) выбранного количественного показателя. Не измерение удаления всей собственной политики. 13 single-input ablations: zero additions, protected identical. Locked union lost sets 2106, оставшиеся 2437 не потерялись при каждом индивидуальном удалении. Не выдавать остаток за внешне-локальное пересечение. Live 4552 и local loss 1659 (36,45%) — другой baseline, не production. Не смешивать first-source credit, provenance partition и ablation. Отчёт Codex 2795/1686/44/18 не полностью верифицирован. Оригинальные JSON могут истечь в CI; [сохранённый отчёт stage2](audit/stage-2-policy-sources-attribution.md) фиксирует hashes и методику. Историческая [атрибуция 05.12](stage3-source-attribution.md) не заменяет rolling.

### Incident #129 — reviewed Steam/Valve RU suffix removals (2026-12-12)

Владелец явно разрешил потерю ровно восьми правил `domain:` при сравнении RU с rolling и неизменённым floor v11.5: `steamcdn-a.akamaihd.net`, `steamcontent.com`, `steamgames.com`, `steampowered.com`, `steamserver.net`, `steamstatic.com`, `steamusercontent.com`, `valve.net`. Это точечное разрешение потери суффиксов, не общий запрет поддоменов, не разрешение потери Full и не изменение STEAM/BLOCK. `test.steampowered.com` не входит в разрешение. Все прочие правила Semantic Gate действуют без изменений. Диагностика [48999599004](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48999599004) подтвердила наличие всех восьми в обоих baseline; STEAM покрывает только пять. Дополнительное исследование этих доменов владельцем не требуется.
