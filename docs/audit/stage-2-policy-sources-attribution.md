# Этап 2 — концепция, политика RU, источники и атрибуция

**Статус:** выполнен. База аудита: main [`e281cb8529f845fec6aeb9e698ae310038610b68`](https://github.com/SpeedeMiner/Geosite-ru-light/commit/e281cb8529f845fec6aeb9e698ae310038610b68), rolling DAT 4543 правила RU, SHA-256 `ba098e91e33193ebb248a195f1fea7362662e45ad6ae8d3ac716fddc8e98b108`. Отчёт подготовлен в Draft PR [#71](https://github.com/SpeedeMiner/Geosite-ru-light/pull/71). Предыдущий [реестр](stage-1-inventory.md) остаётся историческим снимком этапа 1.

## 1. Концепция проекта — вывод для README

GeoSite RU Light — компактный набор правил доменной маршрутизации, формируемый контролируемым конвейером, а не перечень всех сайтов России или простое объединение лент. RU предназначена прежде всего для выбора маршрута DIRECT в конфигурации клиента. Наличие в RU означает решение политики маршрутизации, не доказательство юридической принадлежности, физической географии хостинга, доступности в каждой сети, безопасности или отсутствия региональной блокировки. Успешный анонимный HTTPS не доказывает возможность входа, покупки или воспроизведения видео. Часть иностранных инфраструктурных и IP-check endpoints может иметь обоснованную DIRECT-функцию. BLOCK — отдельная категория, а не обратное множество RU; не включение в RU не равно блокировке.

Уникальные свойства, подтверждённые кодом/артефактами: отобранные положительные категории и закреплённые входы; компактная политика доменных корней; собственный проверенный список и typed approvals; контроль семантического изменения покрытия; сеть исследования/наблюдения с независимыми российскими ASN и uTLS; накопление evidence, ограниченное автоприменение точных правил и проверка релиза. Не заявлять, что все 4543 правила проходят индивидуальную сетевую проверку каждый день. Не приравнивать наличие 18 compact roots к 18 сайтам. Не рекламировать абсолютную полноту, безопасность или уникальность относительно всех конкурентов без сравнительного аудита.

Источники: [README.md](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/README.md), [tools/ru-geosite-filter/build.go](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/ru-geosite-filter/build.go), [tools/geosite-delta/release_policy.go](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/geosite-delta/release_policy.go), [tools/apply_auto_promotion.py](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/apply_auto_promotion.py), [production schedule 48030688359](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48030688359).

## 2. Инвентаризация активных источников

В [data/geosite-inputs.lock.json](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/data/geosite-inputs.lock.json) ровно 10 активных загружаемых входов плюс отдельное дерево v2fly/domain-list-community. Имена/ревизии ниже из lock, роли из [tools/build_ru_category_manifest.py](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/build_ru_category_manifest.py) и [tools/build_geosite_dat.sh](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/build_geosite_dat.sh); tier — [tools/fetch_geosite_sources.py L28-L43](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/fetch_geosite_sources.py#L28-L43). Полные SHA-256 и размеры в lock; сокращённые ревизии в таблице — навигационные, не замена закреплённому входу.

| Вход | Репозиторий | Locked revision | Tier | Реальная селекция / роль |
|---|---|---|---:|---|
| runetfreedom | [runetfreedom/russia-blocked-geosite](https://github.com/runetfreedom/russia-blocked-geosite) | `c439d0fb` | 1 | DAT; selected v2fly-derived positive categories, category-ru required |
| hydra | [hydraponique/roscomvpn-geosite](https://github.com/hydraponique/roscomvpn-geosite) | `bb0e6b38` | 1 | DAT; whitelist, private, category-ru; also 16 separate protected categories |
| grimbird | [GrimbirdUsers/ru-routing-dat](https://github.com/GrimbirdUsers/ru-routing-dat) | `bea48cd3` | 2 | DAT; category-ru-whitelist, ozon, ru-analytics, ru-cdn, ru-finance, ru-medical, ru-retail-extra, ru-transport, ru-tv, ru-whitelist-extended, swift |
| mvrvntn | [mvrvntn/routing](https://github.com/mvrvntn/routing) | `e5919162` | 2 | DAT; category-ru |
| yularzhi | [Yularzhi/geosite_russia](https://github.com/Yularzhi/geosite_russia) | `0979cc83` | 2 | DAT; category-ru, private |
| vpnyasha | [vpnyasha/geosite](https://github.com/vpnyasha/geosite) | `9dfe2e17` | 2 | DAT; our-whitelist, our-category-ru, our-games |
| kirill | [kirilllavrov/RU-domain-list-for-whitelist](https://github.com/kirilllavrov/RU-domain-list-for-whitelist) | `d8504bdc` | 2 | DAT dlc.dat; category-ru |
| davoyan | [Davoyan/mihomo-rule-sets](https://github.com/Davoyan/mihomo-rule-sets) | `11e5ea0b` | 2 | Text category-ru-legacy.txt |
| w1zardz | [w1zardz/amnezia-vpn-russia-split-tunneling](https://github.com/w1zardz/amnezia-vpn-russia-split-tunneling) | `8c8c6aae` | 2 | Text dist/ru-direct-domains.txt; positive-only enrichment |
| kyoresuas | [kyoresuas/ru-direct](https://github.com/kyoresuas/ru-direct) | `c21042d6` | 2 | Text ru-standard.domains.txt; positive-only enrichment |
| v2fly | [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) | `777d056afe68b2643c1ef15f80e7bde3dfa149b1` | — | Дерево для выбора Runetfreedom и прямой положительной экстракции; не независимый DAT feed |
| DigneZzZ / digne | исторический источник | — | — | **Не активный вход**; удалён из fetch/lock/selector, legacy positional slot получает пустой temporary placeholder; исследовательская строка в attribution сохраняется |
| local | данный репозиторий | main выше | — | local/ru.txt, typed manifest, отдельно BLOCK и local/categories/epicgames.txt |
| compact policy | данный репозиторий | main выше | — | 17 TLD-подобных корней плюс service root sber; не внешний список |

### 2.1 Селекция и границы доверия

- v2fly traversal: category-ru, category-ip-geo-detect, файлы *-ru и explicit extras (банки, сервисы, провайдеры). Include только без селектора атрибутов; отрицательные категории blocked/geoblock/re-filter/refilter и ban-token исключаются; отдельно исключены v2fly private, tld-ru, category-geoblock-ru. Это не значит, что private запрещён для всех источников: у Hydra и Yularzhi он выбран явно. Обязательный отсутствующий v2fly include — ошибка; необязательный extra может отсутствовать. В Runetfreedom обязательно category-ru, прочие отсутствующие top-level категории отмечаются, а прямой v2fly импорт дополняет отсутствующие positive suffixes.
- Прямой v2fly импорт из положительных выбранных веток принимает bare/domain suffix, без атрибутов либо только @ru, отбрасывает full/regexp/keyword и selective include, нормализует IDNA. Обязательные зависимости/непустой output проверяются. Этот вывод объединяется с local/ru.txt перед фильтром, но **не является собственным локальным исследованием**; attribution раздельно исключает local и v2fly. Удаление прямой экстракции v2fly не означает возможность удалить дерево v2fly, т.к. оно также формирует manifest.
- DAT Tier 1/2 — оперативная доступность входа, а не рейтинг истинности домена. Tier 1 (Runetfreedom, Hydra) fail-closed при ошибке; Runetfreedom получает checksum. Tier 2 (8 входов) допускает только проверенный last known-good snapshot с совпадающими URL/hash, TTL 21 день, при отсутствии подходящего снапшота сборка не должна молча терять покрытие. Locked режим сверяет схему, ревизии, размер, SHA-256 и tracked tree; staged materialization. Live режим хранит наблюдения и freshness, не заменяет lock/approve автоматически. Учитывать, что cached fallback не равен свежему измерению. [tools/fetch_geosite_sources.py](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/fetch_geosite_sources.py), [tools/locked_geosite_inputs.py](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/locked_geosite_inputs.py).
- Ни одна внешняя лента не является разрешением нового production RU покрытия. Semantic Release Gate проверяет effective changes против approved typed manifest, rolling и numbered floor; допустимые исключения — явно утверждённые. Последний live candidate 4552 (+9) не стал production: выпущена одобренная проекция 4543. При этом schedule может завершиться success. [tools/geosite-delta/release_policy.go](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/geosite-delta/release_policy.go), [tools/geosite-delta/project_release.go](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/geosite-delta/project_release.go), [build log](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48030688359/job/147354610785).

### 2.2 Не путать источники правил и источники доказательств

| Вход | Функция |
|---|---|
| data/v11-external-domain-review.tsv | 276 непустых строк решений: 60 reject, 51 hold, 165 confirmed. Это не отдельный импорт всех имён; gate проверяет coverage и решения. |
| data/v11-approved-effective-ru.txt | 1642 правила в manifest: 1575 full, 67 domain. Typed approval и защита exact scope, а не число новых добавлений текущего релиза. |
| local/ru.txt | 1734 непустых строки: 1575 full, 159 domain; не число уникальных effective additions. |
| data/corporate_discovery_seeds.tsv | Семена исследования. Corporate SAN/CT дают кандидатов; не direct import. |
| SpeedeMiner/Geoip-ru-server | Динамический проверяемый корпоративный CORE/ASN evidence; не перенос IP-префиксов в GeoSite. |
| data/auto-direct-traffic-candidates.tsv | Документированное основание DIRECT для exact host, при этом VPN evidence обязательно; на baseline нет активных записей. |
| automation/domain-verification-state, receipts | История наблюдений/согласованности и подтверждение решений. Не внешний feed и не обход gate. |

Автоплан проверяет не только положительные verdicts: пересечение разрешённых reasons в двух циклах должно быть непустым. Допустимые reasons по `reason_set()`: ru_asn_ip (валидированный CORE snapshot и ru_core у всех ASN), corporate_san_or_seed (cohort corporate_audit, известные seed и TLS_SAN/CT_SAN), trusted_external_ru_feed (external_candidate), direct_traffic_candidate (наличие в документированном списке). Проверяет актуальный цикл, защитные конфликты и уже имеющееся покрытие. VPN-доступность без consistent reason не разрешает добавление. Auto-Promotion добавляет только full; расширение suffix — ручное рассмотрение; отдельные требования к исключениям будут разобраны в этапе 3. [tools/apply_auto_promotion.py L94-L115](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/apply_auto_promotion.py#L94-L115), [tools/apply_auto_promotion.py L149-L196](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/apply_auto_promotion.py#L149-L196).

## 3. Реальная политика формирования RU

| Аспект | Реализация |
|---|---|
| RootDomain / domain: | Имя и поддомены на границе DNS-метки. Не keyword/regex и не произвольная подстрока. |
| Full / full: | Только точное имя. Важно: положительный text parser распознаёт typed prefixes, но loadDomainList возвращает имена, а addPositiveRule определяет final Full **по approved manifest**, а не по префиксу source. Внешние DAT Full обычно становятся RootDomain, кроме explicit approved exact. Не обещать сохранение всех исходных Full. |
| BLOCK | loadBlockDomainList сохраняет RootDomain/Full, Clash DOMAIN соответствует Full; категория отделена от RU, фактический порядок routing rules на клиенте зависит от конфигурации. |
| Hydra | 16 отдельных категорий от append manifest; преобразование source Full в RootDomain, исключение неподдерживаемых типов, prune и детерминированная сортировка, явное локальное дополнение EPICGAMES. Не смешивать эти категории с RU или выдавать их за неизменённые копии upstream. |
| Нормализация | Go trim/lower, текстовый BOM/comments/typed prefixes, удаление начального wildcard/suffix marker и конечной точки; label length/syntax checks, запрет числовой последней метки; допускаются Unicode letters/digits и underscore. Прямой v2fly путь выполняет IDNA, но Go не выполняет универсальную U-label→ACE канонизацию. |
| Компактные правила | 17 корней ru, su, by, kz, xn--90ais, xn--80ao21a, xn--p1ai, moscow, tatar, xn--80adxhks, xn--p1acf, xn--d1acj3b, xn--c1avg, xn--j1aef, xn--80aswg, xn--80asehdb, yandex; плюс sber. Unicode alias TLD распознаются и заменяются компактным canonical root. Глобальные com/org/net не являются компактными; by/kz включены политикой, это не доказательство РФ. sber — намеренная service policy, не заявление о текущем DNS делегировании. |
| Exact approvals | loadExactRUPositiveHosts запрещает некорректные/дублированные typed entries и утверждённый широкий root, поглощающий утверждённые Full. Неодобренный ancestor подавляется и фиксируется в suppressed-roots report. |
| Дедупликация | typed seen key; pruneCoveredDomains удаляет child suffix/Full, если имеется охватывающий root; сортировка и deterministic protobuf. При расчёте охвата нельзя считать все доменные строки независимо. |
| Запреты | Независимо от TSV: no-DIRECT поддеревья 4pda.to и habr.com; reviewed unregistered/retired/parked включая конкретные IDN aliases; stream.kick.com не должен покрываться даже родительским правилом (gate). Held suffix list подавляется в фильтре. |
| Review | reject в общем случае относится к exact имени, а не blanket запрету потомков; hold при попадании в RU даёт upstream drift, confirmed при пропадании тоже drift. Особые запреты поддеревьев проверяют как более широкий root, так и потомков. |
| Финальный контроль | RU должен сохранить 18 compact roots, approved exact types и отсутствие запрещённого покрытия; непустые защищённые категории; gate проверяет effective typed transitions и допускаемые конкретные потери. Неизвестность/парковка не равны разрешению удалить. |

Ссылки на код: [tools/ru-geosite-filter/common.go L22-L97](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/ru-geosite-filter/common.go#L22-L97), [tools/ru-geosite-filter/common.go L164-L188](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/ru-geosite-filter/common.go#L164-L188), [tools/ru-geosite-filter/common.go L319-L389](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/ru-geosite-filter/common.go#L319-L389), [tools/ru-geosite-filter/common.go L442-L483](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/ru-geosite-filter/common.go#L442-L483), [tools/ru-geosite-filter/build.go L55-L102](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/ru-geosite-filter/build.go#L55-L102), [tools/ru-geosite-filter/build.go L129-L165](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/ru-geosite-filter/build.go#L129-L165), [tools/ru-geosite-filter/build.go L208-L288](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/ru-geosite-filter/build.go#L208-L288), [tools/ru-geosite-filter/build.go L490-L615](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/ru-geosite-filter/build.go#L490-L615), [tools/ru-geosite-filter/build.go L688-L807](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/ru-geosite-filter/build.go#L688-L807), [tools/ru-geosite-filter/validate.go](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/ru-geosite-filter/validate.go), [tools/geosite-delta/release_policy.go L18-L56](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/geosite-delta/release_policy.go#L18-L56), [internal/ruretired/icq.go](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/internal/ruretired/icq.go), [internal/ruretired/parked.go](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/internal/ruretired/parked.go), [internal/ruunregistered/domains.go](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/internal/ruunregistered/domains.go). Routing golden assertions включают, например, kaspi.kz, egov.kz, tbank.com, habrastorage.org и запрещают habr.com/4pda.to и неподтверждённые имена: [tests/routing_assertions.yaml](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tests/routing_assertions.yaml). Не выводить новую политику из названия категории.

## 4. Извлечённый CI artifact — подтверждённая атрибуция

Удалось получить ZIP [16137001935](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47991274949/artifacts/16137001935) из [PR CI 47991274949](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47991274949) на 7a1a45aaa3d2cd46ffde76eee52ea6a7602da995 (код и data совпадают с merge, кроме метаданных истории). Архив прочитан локально, без запуска сборки. [Фактический build log](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47991274949/job/147223836499) содержит все 26 строк ATTRIBUTION, числа совпадают с JSON. ZIP SHA-256, рассчитанный при чтении: `ca72949108675e1168d19d414fe4dca5231361a6c7df8ef9f83392b3f7387bf5`. API endpoint отдельного artifact metadata недоступен через fetch; SHA рассчитан по полученным байтам, не объявляется проверенным серверным digest. Доступ через download_workflow_artifact успешен.

| Поле | Locked | Live |
|---|---|---|
| JSON | geosite_RU_source_attribution_locked.json | geosite_RU_source_attribution_live.json |
| JSON SHA-256 | 6ca05ed9f5b2266523c91e2a0f0ac4411323278b061abbf0b57a45d8505e7a15 | 376d03521a17b36cfa8660f966d28e74e2a36005daca863791b2071fc645db53 |
| Baseline DAT SHA-256 | ba098e91e33193ebb248a195f1fea7362662e45ad6ae8d3ac716fddc8e98b108 | 715539232df3612f004998efbed85804e73f05830540793a90ea3f40a6f6117e |
| RU | 4543 | 4552 |
| v2fly revision | 777d056afe68b2643c1ef15f80e7bde3dfa149b1 | 3b638b55da25c985a89e9e00fe124030dea87eab |
| manifest SHA-256 | a8c0e1a5ccbbc7b59f01f4649476b20b347142807179563e0281d62cc69ae163 | b611de68981206a0dc23f354d1bc0fa0a651fbde56ebd97f463ed7ef86967db2 |
| local_sha256 | 8e12bb427c206cd4d600e184fe6e26f2761d4be6f365f14d1f414a258195c049 | тот же |

Все 10 locked input digests совпадают с закреплёнными SHA-256 в main lock, locked baseline равен rolling release digest. Live baseline другой: **исследовательский кандидат, не production**. В live восемь из десяти source hashes отличаются от locked (kirill и kyoresuas неизменны). Не смешивать знаменатели.

### 4.1 Leave-one-source-out: фактические данные

Для каждого входа CI сначала воспроизвёл контрольный DAT побайтно, затем исключил один вход при неизменных остальных и политике; Go/Python независимо сопоставили semantic coverage loss. Hydra при ablation теряет только RU contribution, protected categories сохраняются. `digne` — уже пустой placeholder. `v2fly` — только direct extraction, manifest остаётся. По всем 26 строкам RU added=0 и protected_identical=true. Только digne и v2fly имеют typed_identical=true и dat_identical=true в обоих режимах.

| Вход | Потеря locked | Доля locked RU | Потеря live | Доля live RU |
|---|---:|---:|---:|---:|
| runetfreedom | 142 | 3.13% | 144 | 3.16% |
| hydra | 3 | 0.07% | 3 | 0.07% |
| grimbird | 32 | 0.70% | 29 | 0.64% |
| mvrvntn | 54 | 1.19% | 61 | 1.34% |
| yularzhi | 10 | 0.22% | 10 | 0.22% |
| vpnyasha | 8 | 0.18% | 8 | 0.18% |
| kirill | 1 | 0.02% | 1 | 0.02% |
| davoyan | 126 | 2.77% | 125 | 2.75% |
| w1zardz | 40 | 0.88% | 32 | 0.70% |
| kyoresuas | 4 | 0.09% | 4 | 0.09% |
| digne (неактивный) | 0 | 0.00% | 0 | 0.00% |
| v2fly (прямая экстракция) | 0 | 0.00% | 0 | 0.00% |
| **local/ru.txt** | **1686** | **37.11%** | **1659** | **36.45%** |

Методика: [tools/audit_source_attribution.py L20-L121](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/audit_source_attribution.py#L20-L121), [tools/audit_live_source_attribution.sh](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/tools/audit_live_source_attribution.sh). `lost` — typed rules исходного DAT, чьё coverage исчезает при исключении отдельного входа. Это не raw rule count, не first-source attribution, не число сайтов и не доля трафика. Проценты округлены до двух знаков из целых counts / соответствующий baseline. Суммарное исключение нескольких источников не измерялось. Даже если individual zero-loss, нельзя автоматически удалять несколько источников.

Проверка массивов JSON: locked local losses = 1575 full + 111 domain = 1686. Live = 1556 full + 103 domain = 1659. Locked union всех 13 individual lost-множеств = 2106 разных typed rules (420 от внешних individual ablations + 1686 local; повторов между lost lists нет в этом артефакте); 2437 baseline rules не теряются при каждой из этих проверок по отдельности. Live union = 2076, остаток 2476. **Не интерпретировать остаток как только пересечение внешних и локального:** там общие внешние источники, compact policy и иные сохранённые правила. Это наблюдение по имеющимся множествам, не эксперимент совместного удаления. Перечень loss domains хранится в исходных JSON; настоящий отчёт сохраняет компактную проверяемую сводку вместо копирования всего ZIP.

### 4.2 Собственный вклад и расхождение методов Codex / CI

| Показатель | Значение | Уровень подтверждения |
|---|---:|---|
| Уникальная потеря при исключении local/ru.txt | 1686 / 4543 (37.11%) | **Подтверждён артефактом locked и логом** |
| Из них exact Full | 1575 | Подтверждён lost array |
| Из них suffix RootDomain | 111 | Подтверждён lost array |
| Compact roots | 18 (0.40% от 4543) | Подтверждено кодом/validator, обязательны независимо от local ablation |
| Local losses + compact roots | 1704 (37.51%) | Сумма непересекающихся measured local losses и обязательной политики; компактные roots не теряются в local ablation. Не является измерением удаления всей собственной политики и не исчерпывает её вклад |
| Только внешние по отчёту Codex | 2795 (61.52%) | Не подтверждено CI ablation |
| Обе группы по отчёту Codex | 44 (0.97%) | Не подтверждено CI ablation |
| Только локальные по Codex | 1686 | Численно совпадает с confirmed unique loss; метод группировки Codex неизвестен |

Сумма 2795+1686+44+18=4543 арифметически корректна, однако исходный Codex report с классификацией происхождения не опубликован. Individual ablation не восстанавливает полную partition по двум группам, не измеряет first-source credit, не определяет все правила внешнего происхождения. Поэтому для README **доказуемая формулировка**: «В зафиксированной rolling-сборке 4543 правила RU. При исключении собственного local/ru.txt теряется покрытие 1686 правил (37,11%), из них 1575 точных и 111 суффиксных. Независимо от локального списка применяется 18 компактных корней. Вклад собственной политики шире количества добавленных правил: она сохраняет точность, не допускает необоснованного расширения и защищает одобренное покрытие». Допустимо показывать таблицу individual losses (с пояснением), но не обновлять старую per-source first-credit таблицу числами ablation как если бы это были те же метрики. Не утверждать, что 62,49% — доказанный чистый внешний вклад: это дополнение к 37,51% выбранного показателя, а не измеренная provenance partition.

Исторический v11.21 README и pre-demotion отчёт 05.12 сохраняются как dated snapshots. Устаревший список DigneZzZ нельзя представлять как одиннадцатый активный feed; direct v2fly не равен самостоятельному DAT. Переход к locked CI table предпочтителен без повторной сборки.

## 5. Замечания и задания для этапов 3–4

| ID | Приоритет документации | Вывод / действие |
|---|---|---|
| S01 | Высокий | Убрать смешение historical v11.21 / rolling и first-credit / ablation из действующей части README и паспорта; использовать подтверждённую таблицу locked. |
| S02 | Высокий | Обновить source inventory: 10 fetched + дерево v2fly; DigneZzZ research-only; tier/freshness не равно eligibility. |
| S03 | Высокий | Отдельно объяснить local prefix vs approved exact semantics, политику suppression родительского root, BLOCK и Hydra. |
| S04 | Высокий | Не заявлять универсальную IDNA нормализацию: прямой v2fly делает ACE, Go путь допускает U-label, reviewed aliases явно запрещены. На этапе 3 проверить тесты на эквивалентность произвольных IDN в DAT/SRS/MRS; потенциальный риск документации/совместимости, не подтверждённый regression. |
| S05 | Средний | Не называть все compact roots российскими государственными TLD: список включает by/kz и service root. |
| S06 | Высокий | Не приравнивать VPN-доступность и принадлежность российскому ASN к разрешению DIRECT. Описать четыре reason types, two-cycle intersection, protected conflict, exact-only. |
| S07 | Средний | Отделить source selection (в т.ч. scoped private) от отрицательных категорий и итоговых исключений. Generic reject exact, особые subtrees и parked/retired явно выделены. |
| S08 | Средний | Проверить stale/fallback и live projection в stage 3, особенно на неполных входах. На этом этапе новых production дефектов не доказано. |
| S09 | Средний | Уточнить роль Geoip-ru-server, state, CT/SAN, local categories, historical review. Не менять связанные проекты. |
| S10 | Средний | Зафиксировать стабильные ссылки на attribution evidence (этот отчёт + CI artifact, который может истечь); исходный Codex ZIP/метод provenance недоступны. Полную partition не выдумывать. |

Этап 2 не меняет README/паспорт и production: формулировки готовы к этапу 4. Этап 3 должен проверить точные режимы workflow, trust/canary/ASN, rotation и state transitions, receipts/caps/publish recovery, semantic gate и тесты. Цифры source attribution повторно не пересчитывать, пока baseline и входы не изменились. Внешние сайты и весь список правил не перепроверялись; права доступа/полные ссылки и конфиги будут проверены на этапе 5. Повторных сборок, VPN, delivery и apply не запускалось вручную. Обычный PR CI запускается автоматически на docs/** — не добавлять vpn-live-test.
