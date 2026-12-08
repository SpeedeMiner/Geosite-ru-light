# Ежедневный VPN evidence pipeline

Действующий контракт после PR68–70; [исторический weekly документ](https://github.com/SpeedeMiner/Geosite-ru-light/blob/e281cb8529f845fec6aeb9e698ae310038610b68/docs/weekly-vpn-review.md). Legacy названия jobs сохранены, расписание daily. VPN evidence не является прямым разрешением маршрутизации.

## План

[weekly_vpn_plan.py](../tools/weekly_vpn_plan.py), [augment_weekly_vpn_plan.py](../tools/augment_weekly_vpn_plan.py): 327 archived UNKNOWN, 9 стабильных partitions (36–37 до фильтра), максимум 40 archive и 40 candidates, 80 суммарно, 20/батч, 4 параллельных jobs. До 20 slots yesterday first success, затем oldest/unmeasured; same-day membership не расширяется. Не проверять под compact roots, уже исключённые/непубликуемые archive names пропускаются по политике. Source run/SHA/attempt, state tip, core receipt и redirect snapshot digest привязаны к плану.

Corporate audit использует проверенный CORE/ASN snapshot, seed HTTPS/TLS SAN, CT и ограниченную DNS discovery. [corporate_ct.py](../tools/corporate_ct.py): weekday seed shard, максимум 6 CT queries, 22s общий CT budget, 10s process deadline, 2 MiB response, до 100 names. [run_corporate_audit.sh](../tools/run_corporate_audit.sh): 210s timeout, 4 workers, seed timeout 3s, 200 candidates, 60 DNS, 25 inventory DNS. Durable queue cap 2000; превышение требует review, не молчаливого расширения. Corporate evidence не даёт прямого импорта.

## VPN admission и границы

| Параметр | Значение |
| --- | --- |
| Exits | 2 различных verified RU ASN и public IPv4, >=2 corroborating sources, no conflict |
| Real attempts | 6 на батч, включая первый degraded failure |
| ASN skips | 10 суммарно already-used/degraded skips |
| Pool | до 16 разных hostname/IP, динамическое разнообразие /16 и /20 |
| Connect / wrapper | 16s / 8m TERM +6s |
| Canary | 5 fixed controls, >=3 healthy до и после |
| Probe | 15s host (12s HTTPS + 3s diagnostic), 6s canary, 20 concurrency |

Pinned research adapter c84fc559, Geoip transport 30e797f, inventory snapshot 7eef1ef; полный SHA в [workflow](../.github/workflows/blank.yml). Namespace wrapper, OpenVPN, iptables, /dev/net/tun; jobs read-only, pinned checkouts, credentials not persisted. Admission сверяет фактический выходной ASN, не ASN серверного IP. Degraded pre/post отбрасывает весь batch этого exit, не резервирует healthy quota; negative-only complete batch валиден. Если не хватает здоровых выходов — incomplete, не dead.

Controls www.cbr.ru, www.rambler.ru, lenta.ru, www.interfax.ru, www.nalog.gov.ru; strict verified TLS, HTTP 200, contentful, без parking/WAF, разрешённые aliases. [Canary evidence](weekly-vpn-russian-canary.md), [budget](../tools/weekly_vpn_budget.py), [admission](../tools/weekly_vpn_admission.py). Внешний wrapper не прошёл полный независимый security audit; cleanup logs подтверждают конкретные запуски, не абсолютную изоляцию.

## uTLS и trust

[Go probe](../tools/utls-probe/): HelloChrome_Auto, TLS >=1.2, HTTP/2 или HTTP/1.1, DNS/TCP SO_BINDTODEVICE. IPv4 first, до 4 public addresses, 3s dial; private/reserved rejected. GET bounded body prefix 32 KiB, header limits, approved cross-domain HTTPS redirects, 4 hops (до 6 при verified redirect), no downgrade/loop/nonstandard ports/userinfo. HEAD HTTP80 — диагностика при подходящем TCP/TLS failure, не замена HTTPS. A/AAAA corroboration NXDOMAIN не является доказательством отсутствия регистрации.

InsecureSkipVerify=true используется с обязательным VerifyConnection: hostname, chain, time, ServerAuth проверяются до HTTP. OS pool first; только UnknownAuthorityError разрешает isolated Russian Trusted Root CA fallback (pinned fingerprint, no global CA installation). Peer intermediates не trust roots. Evidence фиксирует system/russian_trusted_ca. [Trust details](utls-russian-trusted-ca.md). Это не полный Chrome и не гарантия прохождения WAF.

## Collector и классификация

[Collector](../tools/weekly_vpn_collect.py) проверяет partition, host/type/url, run/SHA/attempt, ASN/IP, canary и trust, redirect/core digests, пересчитывает verdict. Complete=targets, utls_complete=targets, no errors/skipped; иначе job fails и state не обновляется. Два ASN с полностью отрицательными probes — полноценное evidence.

| Verdict | Значение |
| --- | --- |
| ALIVE_RU / INFRA_EXPECTED | Возможный положительный цикл при согласии DNS/TLS и reasons |
| UNKNOWN / DEAD | Отрицательный цикл, не разрешение удаления |
| PARKED / HTTP_ONLY / HTTPS_INVALID / HTTPS_DOWNGRADE / GEO_OR_WAF_BLOCKED | Reset, quarantine; отдельный manual review |
| VPN_EXIT_DEGRADED | No credit, no reset |
| Contradictory | Reset and quarantine |

Generic 403/404 и 2xx challenge не доказательство работоспособности. INFRA_EXPECTED требует service-specific evidence; успешный анонимный HTTPS не доказывает вход/оплату. Collector удаляет DIRECT reasons при неполноте, противоречии или отсутствии DNS/TLS.

```mermaid
flowchart TD
    P["Plan and pinned inputs"] --> V["Verified RU exit"]
    V --> C{"Pre-canary healthy"}
    C -->|No| X["Reject exit"]
    C -->|Yes| U["uTLS shard"]
    U --> D{"Post-canary healthy"}
    D -->|No| X
    D -->|Yes| E["Evidence from two ASNs"]
    E --> F{"Complete matrix and valid provenance"}
    F -->|No| I["Incomplete: no state write"]
    F -->|Yes, trusted schedule or full manual| Q["State update: positive, negative or quarantine reset"]
    F -->|Yes, PR pilot| R["Read-only report"]
```

PR pilots read-only, ordinary manual VPN skipped. Schedule/full manual могут обновлять state после полного успеха. [Auto-Promotion](auto-promotion.md) и [архитектура](architecture.md). Исторические исследования [calibration](vpn-evidence-calibration.md), [modernization](pipeline-modernization.md).
