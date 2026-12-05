# Паспорт проекта Geosite-ru-light

**Репозиторий:** [SpeedeMiner/Geosite-ru-light](https://github.com/SpeedeMiner/Geosite-ru-light)  
**Дата актуализации:** 5 декабря 2026 года, после слияния PR [№53](https://github.com/SpeedeMiner/Geosite-ru-light/pull/53), [№54](https://github.com/SpeedeMiner/Geosite-ru-light/pull/54), [№55](https://github.com/SpeedeMiner/Geosite-ru-light/pull/55).  
**Назначение:** компактная, оптимизированная и регулярно обновляемая доменная база для раздельной маршрутизации.

Этот документ фиксирует проверенный срез проекта, а не динамический статус будущих запусков. Последующие коммиты документации сами по себе не меняют идентификатор опубликованной сборки.

## 1. Цели и границы проекта

Geosite-ru-light подготавливает и публикует DAT, SRS и MRS. Сами базы не назначают выходы DIRECT, PROXY или BLOCK: порядок и действия определяет клиентская или серверная конфигурация.

- Максимально полное покрытие инфраструктуры России, Беларуси и Казахстана в единой категории RU.
- Зарубежные хосты допускаются в RU при подтверждённой доступности из РФ и обоснованной необходимости DIRECT (например, инфраструктурная зависимость или экономия туннельного трафика). Сам по себе успешный TLS или HTTP не доказывает пригодность сервиса.
- Точные full-правила предпочтительнее необоснованного расширения до суффикса. Глобальные зоны .com, .net, .org не добавляются целиком.
- Не проводить поиск исключений внутри 18 свёрнутых корней; не создавать отдельные KZ, BY, RU-BLOCKED.
- BLOCK и 16 категорий Hydra сохраняются отдельно от RU; клиентские профили и GeoIP находятся вне области изменений этой базы.
- Автоматизация поиска, проверки и сопровождения выполняется с независимым семантическим контролем и безопасным режимом по умолчанию.

## 2. Актуальный проверенный срез

| Параметр | Значение |
| --- | --- |
| Ветка разработки | main |
| Коммит опубликованной сборки | [94c1f4c40561d529419b20f3f03fd66646bd9e39](https://github.com/SpeedeMiner/Geosite-ru-light/commit/94c1f4c40561d529419b20f3f03fd66646bd9e39) |
| Последний проверенный production run | [47528695629](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47528695629), push, SUCCESS, 65 секунд |
| Rolling-релиз | [latest-optimized](https://github.com/SpeedeMiner/Geosite-ru-light/releases/tag/latest-optimized) |
| Ветка CDN | release |
| Последний номерной релиз | [v11.21](https://github.com/SpeedeMiner/Geosite-ru-light/releases/tag/v11.21), исторический срез, не равен текущему rolling |
| RU | 4 604 правила: 3 032 suffix и 1 572 exact |
| Категорий / всего правил | 18 / 5 651 |
| DAT / RU SRS / RU MRS | 114 222 / 30 799 / 33 190 байт |
| Post-publish | 81/81: 43 GitHub Releases и 38 jsDelivr CDN, обе проверки с первой попытки |
| Auto-Promotion | dry-run; в логах production run переменная AUTOPROMOTION_MODE пуста |
| Состояние проверок | automation/domain-verification-state; на момент сверки ветка ещё отсутствует (API 404), bootstrap на первом успешном schedule |
| Тесты | 118 Python, Go-тесты filter/delta/uTLS, 222/222 golden assertions |
| Аварийные Issue | 0 с заголовком Scheduled GeoSite pipeline failure на момент проверки |

SHA-256 опубликованных RU-файлов:

| Файл | SHA-256 |
| --- | --- |
| geosite_RU.dat | `888ab5639610cc2fde1e76b7f11f44199188aeb47d7651cb16ba0bfa16bac0df` |
| geosite_RU.srs | `7b61eee73595ffb553c5d7aa2b4d2749759cd9b8804dcaa3295b32a5fc426288` |
| geosite_RU.mrs | `31030359a68548e9c5df8bbe84d7ab882f5df2ff81e88e8ecdb34bd6272c81a8` |

Инварианты слияния PR №55: четыре защищённых файла совпадают с исходным main побайтно, 18 категорий и 4 604 RU сохранены, дельта RU 0/0, DAT идентичен прежнему rolling. Файл data/domain-verification-state.json отсутствует в main. Клиентские конфиги и Geoip-ru-server не изменялись.

## 3. Источники и измеренный вклад

В рабочем конвейере осталось **10 загружаемых внешних списков + дерево v2fly/domain-list-community** (11 внешних входов), собственный список и компактные корни. DigneZzZ исключён из обязательных загрузок и locked-входов, но доступен как необязательный исследовательский фид.

Данные ниже — индивидуальная абляция до перевода DigneZzZ в исследовательский режим, выполненная 5 декабря в [CI 47525409004](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47525409004), [отчёт атрибуции](stage3-source-attribution.md). Абляция показывает потерю эффективного покрытия при удалении одного входа; проценты рассчитаны от 4 604 RU в locked-сборке, а не от числа сайтов. Строки не суммируются, перекрытие источников не позволяет вывести из них общий эксклюзивный вклад внешних списков.

| Вход | Уникальная потеря locked | Доля locked RU | Уникальная потеря live | Роль |
| --- | ---: | ---: | ---: | --- |
| Собственный local RU | 1 683 | 36,56% | 1 658 | Локальный вклад |
| Runetfreedom | 142 | 3,08% | 144 | Tier 1 |
| Davoyan | 127 | 2,76% | 126 | Tier 2 |
| mvrvntn | 54 | 1,17% | 63 | Tier 2 |
| w1zardz | 40 | 0,87% | 32 | Tier 2 |
| GrimBird | 32 | 0,70% | 29 | Tier 2 |
| Yularzhi | 10 | 0,22% | 10 | Tier 2 |
| VPNyasha | 8 | 0,17% | 8 | Tier 2 |
| kyoresuas | 4 | 0,09% | 4 | Tier 2 |
| Hydra (только RU) | 3 | 0,07% | 3 | Tier 1; отдельно 16 защищённых категорий |
| Kirill | 1 | 0,02% | 1 | Tier 2 |
| v2fly, прямое извлечение | 0 | 0,00% | 0 | Дерево необходимо для выбора категорий; импорт сохранён |
| DigneZzZ | 0 | 0,00% | 0 | Только исследовательский фид |

Tier 1 требует свежей загрузки; для Tier 2 предусмотрен проверяемый кеш на 21 день (URL, возраст, SHA-256). Fallback не разрешает публиковать плановую сборку как свежую. Push, PR и ручные сборки используют [data/geosite-inputs.lock.json](../data/geosite-inputs.lock.json). Номерные архивы восстанавливаются с соответствующими им историческими кодом и lock.

Нулевая индивидуальная абляция DigneZzZ подтверждена и после изменения в финальном CI PR №55. Нулевой вклад прямого извлечения v2fly не доказывает безопасность совместного удаления обоих путей; v2fly сохраняется.

## 4. Состав базы

Числа подтверждены логами компиляции и декомпиляции SRS/MRS production run 47528695629.

| Категория | Правил | Назначение |
| --- | ---: | --- |
| RU | 4 604 | Региональные и проверенные сервисы |
| BLOCK | 44 | Локальный набор блокировки |
| WIN-SPY | 323 | Телеметрия Windows |
| YOUTUBE | 177 | YouTube |
| APPLE | 92 | Apple |
| MICROSOFT | 66 | Microsoft |
| RIOT | 54 | Riot Games |
| PINTEREST | 50 | Pinterest |
| GOOGLE-DEEPMIND | 41 | Google DeepMind |
| STEAM | 40 | Steam |
| TWITCH | 40 | Twitch |
| GOOGLE-PLAY | 29 | Google Play |
| GITHUB | 27 | GitHub |
| EPICGAMES | 27 | Epic Games |
| TELEGRAM | 26 | Telegram |
| TWITCH-ADS | 5 | Реклама Twitch |
| ESCAPEFROMTARKOV | 4 | Escape from Tarkov |
| FACEIT | 2 | FACEIT |
| **Итого** | **5 651** | **18 категорий** |

RU: 65,86% суффиксов (3 032) и 34,14% точных правил (1 572). BLOCK: 43 суффикса и 1 точное правило. Остальные 16 категорий Hydra содержат 1 003 правила.

## 5. Архитектура сборки

1. Получение и проверка live/locked-входов; подготовка манифеста категорий на основе v2fly.
2. Go-фильтр ru-geosite-filter: нормализация, дедупликация, сворачивание корней, соблюдение full/domain и ручных исключений.
3. 18 компактных корней: ru, su, by, kz, рф, бел, қаз, moscow, москва, tatar, рус, дети, орг, ком, сайт, онлайн, yandex, sber. В исходниках IDN сериализуются в Punycode. Sber — служебный корень, не глобальная зона общего назначения.
4. Исключения: habr.com, 4pda.to, stream.kick.com и 31 исторически проверенный незарегистрированный домен. Исторический [domains.go](../internal/ruunregistered/domains.go) неизменён; отдельный [full_losses.go](../internal/ruunregistered/full_losses.go) пуст и предназначен для типизированного разрешения новых Full-потерь после доказанной регистрации/отсутствия регистрации согласно политике.
5. Сборка DAT, SRS и MRS с проверкой соответствия точных/суффиксных правил после декомпиляции. [Golden assertions](../tests/routing_assertions.yaml): 39 положительных + 35 отрицательных на каждый формат (222 проверки).
6. Semantic Release Gate: сравнение с rolling и историческим locked floor, точный контроль защищённых категорий, утверждённого манифеста и исключений. Неутверждённая эффективная дельта на schedule отправляется на review, не в production.
7. Sealed bundle: публикация 43 файлов Releases и 38 файлов ветки release; независимая проверка всех загрузок по SHA-256. До восьми CDN-попыток (offset 0, 15, 45, 105, 195, 315, 435, 555 секунд); повторяются только неуспешные файлы.
8. Отдельные исследовательские jobs: корпоративный аудит, VPN-план, измерение, коллектор, карантин и Auto-Promotion. Schedule-alert сигнализирует об ошибке критических jobs.

## 6. Ключевые файлы и инструменты

| Файл / каталог | Назначение |
| --- | --- |
| [tools/ru-geosite-filter/](../tools/ru-geosite-filter/) | Go-сборщик DAT и фильтрация |
| [tools/geosite-delta/](../tools/geosite-delta/) | Семантическая дельта, release gate и точный promotion gate |
| [tools/utls-probe/](../tools/utls-probe/) | Go HTTPS-чекер Chrome uTLS, HTTP/2 |
| [fetch_geosite_sources.py](../tools/fetch_geosite_sources.py) | Загрузки и проверяемый кеш |
| [fetch_geoip_corporate.py](../tools/fetch_geoip_corporate.py) | Получение актуальных GeoIP corporate assets v41+, сверка метаданных и SHA-256 |
| [corporate_ct.py](../tools/corporate_ct.py), [discover_corporate_domains.py](../tools/discover_corporate_domains.py) | CT/SAN и другие корпоративные сигналы |
| [build_domain_research_queue.py](../tools/build_domain_research_queue.py), [augment_weekly_vpn_plan.py](../tools/augment_weekly_vpn_plan.py) | Фильтрация, объединение и приоритизация очереди |
| [weekly_vpn_plan.py](../tools/weekly_vpn_plan.py), [weekly_vpn_utls.py](../tools/weekly_vpn_utls.py), [weekly_vpn_collect.py](../tools/weekly_vpn_collect.py) | Ротация, изолированный VPN-замер, проверка полноты и происхождения доказательств |
| [weekly_vpn_classify.py](../tools/weekly_vpn_classify.py) | Классификация uTLS-наблюдений |
| [domain_verification_state.py](../tools/domain_verification_state.py), [persist_domain_verification.py](../tools/persist_domain_verification.py) | Счётчики циклов, карантин и state-only запись |
| [check_domain_registration.py](../tools/check_domain_registration.py) | Проверка регистрации DNS/RDAP/WHOIS |
| [apply_auto_promotion.py](../tools/apply_auto_promotion.py) | Dry-run, безопасное автоприменение и публикация в том же job |
| [publish_geosite_release.sh](../tools/publish_geosite_release.sh), [verify_geosite_distribution.py](../tools/verify_geosite_distribution.py) | Публикация и сверка доставки |
| [publish_weekly_review.py](../tools/publish_weekly_review.py) | Draft PR для review и превышения Safety Cap |
| [data/v11-approved-effective-ru.txt](../data/v11-approved-effective-ru.txt) | Утверждённая политика эффективного RU |
| [data/auto-direct-traffic-candidates.tsv](../data/auto-direct-traffic-candidates.tsv) | Документированные точные кандидаты DIRECT, не автоматический допуск |
| [tests/routing_assertions.yaml](../tests/routing_assertions.yaml) | Эталонная регрессия |
| [docs/pipeline-modernization.md](pipeline-modernization.md) | Архитектура и премержевые меры |
| [docs/stage3-auto-promotion.md](stage3-auto-promotion.md) | Политика и ввод Auto-Promotion |
| [docs/stage3-source-attribution.md](stage3-source-attribution.md) | Отчёт атрибуции |

## 7. Исследование, сетевые проверки и карантин

### 7.1. uTLS-движок

| Параметр | Реализация |
| --- | --- |
| TLS | HelloChrome_Auto, проверка цепочки сертификата и имени хоста |
| HTTP | HTTP/2 через ALPN, fallback HTTP/1.1 |
| Изоляция | Linux network namespace + OpenVPN; SO_BINDTODEVICE для DNS и TCP |
| Независимость | Не менее двух различных проверенных российских ASN и разных IP выходов |
| Размер shard | До 20 хостов, до четырёх параллельных runner |
| Лимиты | 12 секунд на хост, до 32 КиБ тела на hop, до 4 HTTPS hops (не более 3 переходов в пределах регистрируемого домена) |
| Доказательства | DNS, IP соединения, TLS, SAN/Subject/Issuer, ALPN, HTTP-статус, избранные заголовки, title, ограниченный образец тела, CORE IP |

Отдельные пилоты PR №54/55 подтвердили работу через AS8416, AS8369 и AS12389. Финальный [CI PR №55 47528236210](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47528236210): 4/4 хоста, AS12389 и AS8416, 0 skipped, 0 integrity_errors, cleanup_failed=0, host_firewall_restored=true. Это ограниченный пилот, не полная проверка всех кандидатов.

### 7.2. Corporate audit и CT/SAN

GeoIP-входы загружаются динамически с v41+ и проверяются по метаданным/хешам. В проверенном срезе аудита — 154 ASN политики и 456 CORE-префиксов; эти числа не являются постоянной конфигурацией.

CT-запросы выполняются только для проверенных точных корпоративных сидов: максимум шесть, до 10 секунд каждый, ограничены размером ответа и числом извлекаемых имён. Wildcard не расширяется. CT/co-SAN — исследовательский сигнал, не доказательство принадлежности или пригодности DIRECT. Проверка DNS/HTTPS выполняется отдельно. Ошибки 429/502/503, сетевые таймауты и некорректный JSON фиксируются предупреждениями; SAN и независимые сигналы сохраняются.

В финальном CI зафиксировано пять реальных CT-таймаутов, 160 строк аудита, 31 хост вне RU, 27 вне всех категорий, 27 кандидатов в очереди. Не все 27 являются исключительно CT-кандидатами. Очередь ограничена 2 000 хостами; за плановый цикл отбирается до 40 исследовательских кандидатов, остальные сохраняются при успешной записи состояния. PR-пилот ограничен четырьмя целями (до двух из новой очереди).

### 7.3. 327 UNKNOWN и персистентное состояние

Архив ноябрьского аудита: 4 495 уникальных проверявшихся FQDN; остаточные 327 UNKNOWN в [docs/ru-audit-unknown-2026-11-25.txt](ru-audit-unknown-2026-11-25.txt). Стабильная ротация: 9 групп по 36–37 хостов, якорь 7 декабря 2026, интервал 63 дня. Внешние кандидаты — недельный интервал. В ротацию допускаются только ещё присутствующие в RU явные правила, поэтому фактический размер батча может быть меньше.

Состояние сохраняется в data/domain-verification-state.json **только в automation/domain-verification-state**, на доверенном schedule main при полном отчёте. При отсутствии ветки и seed-файла создаётся начальное состояние. Same-week rerun идемпотентен. State push не запускает сборку main. На момент этого паспорта удалённая ветка ещё отсутствует; тесты bootstrap прошли на локальном Git, фактическая первая запись ожидается 7 декабря.

После трёх последовательных полных неуспешных циклов назначается проверка регистрации. Два разных авторитетных NS/IP должны подтвердить AA NXDOMAIN с родительской SOA; дополнительно требуется отрицательный ответ RDAP (IANA bootstrap) либо явный WHOIS-ответ при отсутствии RDAP bootstrap. Неполное доказательство не разрешает удаление.

| Бюджет | Значение |
| --- | ---: |
| RDAP / WHOIS | 7 с на запрос |
| Авторитетный DNS | 3 с на запрос |
| Суммарный timeout домена | 45 с |
| Проверок регистрации за цикл | До 40 |
| Параллельность | До 4 |
| Общий бюджет | 360 с |
| Резерв перед новой группой | 47 с |

Хвост очереди сохраняется как registration_pending; непроверенный домен не считается незарегистрированным.

## 8. Классификация и Auto-Promotion

| Статус | Значение |
| --- | --- |
| ALIVE_RU | Проверенный TLS и содержательный доступный ответ |
| INFRA_EXPECTED | Подтверждённая сервисная природа ответа; одного 403 или сертификата недостаточно |
| GEO_OR_WAF_BLOCKED | Признаки геоограничения, WAF/challenge или блокирующей заглушки |
| UNKNOWN | Недостаточные/противоречивые доказательства |
| DEAD | Подтверждённый отказ TCP-соединения с HTTPS |
| UNREGISTERED | Отдельное подтверждение отсутствия регистрации |

Поле legacy_verdict сохраняет обратную совместимость (INFRASTRUCTURE). Причина блокировки по одному статусу не устанавливается.

| Предохранитель | Политика |
| --- | --- |
| Режим | Repository Variable AUTOPROMOTION_MODE: строго apply включает запись только на trusted main с evidence gate; любое другое значение — dry-run; PR никогда не применяет |
| Добавление full: | Два последовательных недельных успешных цикла, минимум два проверенных RU ASN в каждом, DNS/TLS и согласованные причины DIRECT |
| Обоснование DIRECT | Подтверждённый CORE IP, проверенная корпоративная связь/SAN, свежий доверенный RU-feed или документированный traffic-кандидат, согласно коду |
| Исключение | Три последовательных неуспешных цикла UNKNOWN-ротации, независимые ASN, свежая регистрационная проверка, точный тип и отсутствие конфликтов |
| domain: | Не менее пяти full-хостов одного регистрируемого домена; предложение для ручного ревью, никогда автоматическое расширение |
| Safety Cap | 50 добавлений / 20 исключений; при превышении — блокировка записи, отчёт; в apply Draft PR для ручного ревью |
| Противоречия | Различные вердикты ASN, WAF/геоблок, пропущенный цикл или смена источника/типа нарушают streak |
| Транзакция | Изолированная сборка и тесты → sealed bundle → main → state → публикация в том же job → проверка 81 загрузки |
| Частичный сбой | Сверка receipts до планирования даже при пустой дельте; ошибка при рассинхронизации; без автоматического rollback |
| Восстановление | Ручной workflow_dispatch с promotion_publish_only=true после сверки main/state; не повторяет Auto-Promotion |

Запись standard GITHUB_TOKEN не запускает обычный on:push workflow. Поэтому apply использует уже проверенный комплект в том же job и новый main SHA, а не ждёт следующей недели. Это реализовано и покрыто тестами; **боевой apply ещё не выполнялся**. Тест локального Git проверяет порядок записи main → state, публикация в этом тесте подменена. Слияние PR №55 не меняло production-правила.

## 9. CI/CD и расписание

Workflow [Build Ultimate Light RU Geosite (Optimized v11.21)](../.github/workflows/blank.yml), concurrency cancel-in-progress: false. Schedule: понедельник 00:00 UTC / 03:00 МСК / 05:00 UTC+5, cron 0 0 * * 1. Первый полный плановый запуск после модернизации — **7 декабря 2026, 05:00 UTC+5**.

| Job | Явный timeout | Назначение |
| --- | ---: | --- |
| build | 30 мин | Сборка, тесты, семантический gate, sealed bundle |
| publish | 15 мин | Проверенная публикация |
| post-publish | 15 мин | Проверка 43 Releases и 38 CDN файлов |
| corporate-audit | 8 мин | Исследовательский GeoIP/CT/SAN аудит |
| weekly-vpn-plan | 5 мин | Объединение базового плана и очереди |
| weekly-vpn-measure | 25 мин/shard | Изолированные замеры |
| weekly-vpn-collect | Не задан отдельно | Сбор, проверка полноты и provenance |
| weekly-vpn-quarantine | 20 мин | Регистрация и state-only запись (schedule main) |
| weekly-review | 5 мин | Draft PR с неутверждёнными дельтами |
| auto-promotion | 60 мин | План, валидация, опциональное применение и доставка |
| schedule-alert | 5 мин | Issue при failure критического job на schedule |

Push ограничен main и путями к коду/входам/тестам; docs-only commit не запускает push-публикацию. PR не публикует. Штатный dry-run, no-op, review_pending и успешно обработанный Safety Cap не являются аварийными сбоями. Ошибка создания требуемого review или неуспешная доставка — операционные ошибки.

## 10. Публикуемые форматы и доставка

- DAT: Xray/V2Ray, все 18 категорий в одном файле.
- SRS: sing-box, 18 отдельных бинарных наборов и checksum-манифест.
- MRS: mihomo behavior domain, 18 отдельных бинарных наборов и checksum-манифест.
- [GitHub Releases](https://github.com/SpeedeMiner/Geosite-ru-light/releases) — номерные и rolling-релизы.
- [GitHub Raw](https://github.com/SpeedeMiner/Geosite-ru-light/tree/release) и [jsDelivr](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geosite-ru-light@release/geosite_RU.dat) — runtime-файлы ветки release.

При расхождении CDN с sealed SHA-256 следует использовать проверенный GitHub Release. Восстановление номерных снимков: [release-recovery.md](release-recovery.md), [reproducible-build.md](reproducible-build.md).

## 11. Связанные проекты

| Репозиторий | Роль |
| --- | --- |
| [Geosite-ru-light](https://github.com/SpeedeMiner/Geosite-ru-light) | Основная доменная база и исследовательский конвейер |
| [Geosite-ru-server](https://github.com/SpeedeMiner/Geosite-ru-server) | Производная серверная RU-база, синхронизация отдельно |
| [Geoip-ru-server](https://github.com/SpeedeMiner/Geoip-ru-server) | Динамический корпоративный ASN/CORE источник v41+ |
| [RU-Speede-VPN](https://github.com/SpeedeMiner/RU-Speede-VPN), [MyRoute](https://github.com/SpeedeMiner/MyRoute) | Клиентские профили и действия маршрутизации |
| [reality-scanner-v2](https://github.com/SpeedeMiner/reality-scanner-v2) | Отдельный исследовательский инструмент |

Расписания и актуальные релизы связанных репозиториев проверяются отдельно; этот паспорт не утверждает их текущую синхронизацию.

## 12. Завершённые этапы модернизации

| PR | Результат |
| --- | --- |
| №53 | Golden tests, sealed bundle, проверка доставки, девятинедельная ротация |
| №54 | uTLS/HTTP2, доказательная классификация, durable quarantine, бюджет регистрации и schedule-alert |
| №55 | CT/SAN, исследовательская очередь, абляция источников, Auto-Promotion с fail-safe mode, reconciliation и same-run публикацией |

Проверяемые результаты:
- [CI PR №54 47524253017](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47524253017) и [production 47524564703](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47524564703).
- [CI атрибуции 47525409004](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47525409004).
- [CI PR №55 47528236210](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47528236210).
- [Production 47528695629](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47528695629).

## 13. План ввода в эксплуатацию

| Приоритет | Следующее действие | Критерий |
| --- | --- | --- |
| Высокий | 7 декабря, 05:00 UTC+5: первый schedule в dry-run | Проверить live-входы, первую группу UNKNOWN (до 37), реальные новые кандидаты, полноту VPN-отчёта, bootstrap state, dry-run и отсутствие ложных алертов |
| Высокий | 14 декабря, 05:00 UTC+5: второй schedule в dry-run | Сверить накопленные streak и причины DIRECT; если кандидатов с двумя успешными циклами нет, продолжать наблюдение |
| Высокий | Решение о включении apply | Только после отдельного ручного одобрения результатов двух или более успешных плановых циклов, проверки reconciliation и согласованности состояния; не автоматически по календарю |
| Средний | Следующий номерной релиз | После стабилизации и ревью нового снимка с воспроизводимым lock |
| Низкий | Удаление объединённых feature-веток PR №54/55 | Через GitHub UI или авторизованный API; на момент актуализации автоматическое удаление отключено |

Ограничения: полный плановый VPN-прогон, реальный bootstrap удалённой state-ветки и production apply ещё не подтверждены. Состав очереди 7 декабря будет зависеть от свежих источников, фильтрации и состояния, поэтому число 27 из пилота не является гарантией будущего запуска. Все неизвестные домены и недоказанные причины DIRECT остаются в исследовательской зоне. Автоматизация не заменяет ручную сверку частичной транзакции.

## 14. Итог

Архитектура трёх этапов внедрена в main: компактная база, строгое покрытие, воспроизводимые входы, независимый release gate, сетевой аудит и долговременное состояние. На 5 декабря production-публикация подтверждена 81/81, DAT не изменился, режим Auto-Promotion — dry-run. Следующая цель — подтвердить устойчивость полного недельного цикла, прежде чем разрешать реальные автоматические изменения правил.
