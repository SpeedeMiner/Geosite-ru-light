# Weekly RU candidate review — 2026-12-02

## Scope and result

This report evaluates the 85 effective suffix candidates from the [scheduled-source dry run](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/46848316974). Their source inputs were live and the candidate had no loss against rolling. This is an observation snapshot, not a current lockfile or an approved replacement of the source inputs.

Decision: two exact hosts are proposed, not the upstream suffixes: `full:cian.tech` and `full:lk.goodline.info`. The other 83 original suffixes remain on hold and are not approved for RU. This is a conservative routing disposition, not a claim that each held domain is dead, malicious, foreign or definitively unrelated.

* [CIAN's official agreement](https://www.cian.ru/legal-documents/agentskij_dogovor_publichnaya_oferta__0) names cian.tech as a CIAN site. The HTTPS probe reached an anti-bot challenge, not the actual service. The exact apex is proposed; no site functionality or RU network access was proven.
* [Goodline's official site](https://www.goodline.ru/for-neural-networks/) names lk.goodline.info as its customer portal. The [portal](https://lk.goodline.info/) returned an HTTPS page to the web reader. The apex goodline.info redirects to goodline.ru in the probe. Only the named exact portal is proposed. No login, payment or RU network functionality was tested.
* [cloudpayments.com](https://cloudpayments.com/) identifies a US company; [Russian CloudPayments](https://cloudpayments.ru/about/) identifies a separate T-Bank business. The matching name is insufficient to approve routing; relationship remains unverified.
* avito.io, drweb.net, mts.digital and wildberries.tech resolved to the same two IPs associated with the earlier Afternic observation. A shared address is not conclusive proof of parking; retain hold pending authoritative current ownership and parking evidence.
* amocrm.com redirected to kommo.com; tpay.me redirected to tpaymobile.com. Redirects and similar branding do not establish Russian ownership. Several international IP checkers are operational but attribution or a specific routing decision is absent.

## Method and limits

[Read-only runner probe](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/46856709251) used DNS plus HTTPS GET with certificate verification on port 443, followed redirects, and recorded the result from **one GitHub runner** on 2026-12-02. No RU vantage was used. DNS resolver failure, network timeout, anti-bot response, HTTP 403/404 or an invalid certificate is not evidence that a domain is unregistered or unavailable from Russia. Titles and redirects are observations, not ownership proof. An HTTPS-to-HTTP redirect is not evidence of working HTTPS at the destination. TLS errors were not bypassed. IP checker names are not automatically approved merely because similar entries exist.

All 85 original suffix candidates have a disposition in this table. “Hold” means excluded from this promotion pending ownership, scope or routing evidence; it does not imply an exhaustive ownership investigation. The approved manifest covers the two exact hosts only, and the live-source schedule can still create a review queue for its unapproved additions.

| Candidate suffix | Probe result | Final host | Page title | Decision |
| --- | --- | --- | --- | --- |
| `admkamyshin.info` | HTTP 200 |  | Камышин - Официальный сайт Администрации городского округа | hold: insufficient evidence |
| `amediateka.tech` | <urlopen error [Errno 111] Connection refused> |  |  | hold: insufficient evidence |
| `amocrm.com` | HTTP 200 |  | Kommo: AI CRM for sales & messaging automation | hold: insufficient evidence |
| `avito.io` | HTTP 200 |  |  | hold: insufficient evidence |
| `barnaul.org` | Remote end closed connection without response |  |  | hold: insufficient evidence |
| `cabinet-web-service.com` | <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate in cer |  |  | hold: insufficient evidence |
| `cdek.com` | <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer cer |  |  | hold: insufficient evidence |
| `cian.tech` | HTTP 200 |  | Are you not a robot? | narrow: full:cian.tech |
| `cloudpayments.com` | HTTP 200 |  | Cloud Payments | hold: different operator |
| `ddos-guard.com` | <urlopen error [Errno -3] Temporary failure in name resolution> |  |  | hold: insufficient evidence |
| `devmachine.ai` | HTTP 200 |  | DevMachine AI — ИИ-агент для кода без VPN | hold: insufficient evidence |
| `dl-ru.hasslecdn.com` | HTTP 403 |  | 403 Forbidden | hold: insufficient evidence |
| `dl.hasslecdn.com` | HTTP 403 |  | 403 Forbidden | hold: insufficient evidence |
| `drweb.net` | HTTP 200 |  |  | hold: insufficient evidence |
| `dzen.com` | HTTP 404 |  |  | hold: insufficient evidence |
| `gamestores.app` | HTTP 200 |  | Создай сайт для сервера RUST, HURTWORLD или UNTURNED с донатом GameStores.io | hold: insufficient evidence |
| `geomyip.com` | HTTP 200 |  | GeoMyIP - My IP, IP address lookup, geolocation, location and IP address information | hold: insufficient evidence |
| `goodline.info` | HTTP 200 |  | Официальный сайт Goodline: тарифы на интернет и телевидение в г. Кемерово и Кемеровской области | narrow: full:lk.goodline.info |
| `gosuslugi.app` | <urlopen error [Errno -2] Name or service not known> |  |  | hold: insufficient evidence |
| `hassle.online` | HTTP 200 |  | HASSLE ONLINE - это новая игра в жанре экшен-RP с открытым миром для Android и iOS устройств | hold: insufficient evidence |
| `ip.admin.io.vn` | HTTP 200 |  |  | hold: insufficient evidence |
| `ip.api.skk.moe` | HTTP 403 |  | Captcha   Sukka | hold: insufficient evidence |
| `ip.teoh.io` | HTTP 403 |  | Just a moment... | hold: insufficient evidence |
| `ip6.admin.io.vn` | HTTP 200 |  |  | hold: insufficient evidence |
| `ipshu.com` | HTTP 200 |  | Router Login & IP Address Lookup   IP Address(English)-IPSHU | hold: insufficient evidence |
| `ipv6-ip.hetzner.com` | <urlopen error [Errno 101] Network is unreachable> |  |  | hold: insufficient evidence |
| `ipwho.io` | HTTP 200 |  | IP Geolocation API without the cloud tax   IPWho | hold: insufficient evidence |
| `ipwho.org` | HTTP 200 |  | IP Geolocation API without the cloud tax   IPWho | hold: insufficient evidence |
| `ivicdn.com` | HTTP 200 |  | Онлайн-кинотеатр Иви - фильмы, сериалы и мультфильмы смотреть онлайн бесплатно в хорошем качестве | hold: insufficient evidence |
| `kaspiysk.org` | HTTP 200 |  | ������������� ��������� — ������� �������� | hold: insufficient evidence |
| `kchr.info` | HTTP 403 |  | 403 Forbidden | hold: insufficient evidence |
| `khural.org` | <urlopen error [Errno 101] Network is unreachable> |  |  | hold: insufficient evidence |
| `launcher.hassle-games.com` | HTTP 403 |  | 403 Forbidden | hold: insufficient evidence |
| `megafon.cloud` | <urlopen error [Errno -5] No address associated with hostname> |  |  | hold: insufficient evidence |
| `mng.tl` | <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer cer |  |  | hold: insufficient evidence |
| `moscow.ovh` | HTTP 200 |  | Хостинг Rust, Hurtworld, ARK   Moscow.OVH | hold: insufficient evidence |
| `mts.digital` | HTTP 200 |  |  | hold: insufficient evidence |
| `murom.info` | HTTP 200 |  | Администрация округа Муром — Городские услуги, события и советы по самым актуальным вопросам — всё о | hold: insufficient evidence |
| `myip.ai` | HTTP 200 |  | Your IP address · myip.ai | hold: insufficient evidence |
| `myip.bg` | HTTP 200 |  | Какво е моето IP? Моят IP адрес и информация за връзката   MyIP.bg | hold: insufficient evidence |
| `myip.com.au` | HTTP 403 |  | Just a moment... | hold: insufficient evidence |
| `myip.foo` | HTTP 403 |  | Just a moment... | hold: insufficient evidence |
| `myip.now` | HTTP 200 |  | What Is My IP Address? - myip.now | hold: insufficient evidence |
| `myip.tech` | HTTP 200 |  | MyIP.tech - Your IP address | hold: insufficient evidence |
| `myip.world` | HTTP 200 |  | What is my IP? - My IP World | hold: insufficient evidence |
| `myip.ws` | HTTP 403 |  |  | hold: insufficient evidence |
| `myip.xyz` | <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: certificate has expired (_ssl. |  |  | hold: insufficient evidence |
| `nekudo.com` | HTTP 200 |  | IP Address Lookup and Geolocation API   IPapi | hold: insufficient evidence |
| `novoshakhtinsk.org` | HTTP 200 |  | - Официальный сайт Администрации г.Новошахтинска | hold: insufficient evidence |
| `ntagil.org` | HTTP 200 |  | Нижний Тагил. Официальный сайт города | hold: insufficient evidence |
| `o7.com` | <urlopen error _ssl.c:1063: The handshake operation timed out> |  |  | hold: insufficient evidence |
| `online-service-account.com` | <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate in cer |  |  | hold: insufficient evidence |
| `oskol.city` | HTTP 200 |  | Оскол Сити — Городской сайт Старого Оскола | hold: insufficient evidence |
| `payselection.com` | <urlopen error [Errno -3] Temporary failure in name resolution> |  |  | hold: insufficient evidence |
| `podryad.tv` | HTTP 200 |  | Подключить домашний интернет во Владивостоке   Интернет провайдер Подряд | hold: insufficient evidence |
| `redcom.net` | <urlopen error [Errno -5] No address associated with hostname> |  |  | hold: insufficient evidence |
| `rt-english.com` | HTTP 200 |  | RT - Breaking News, Russia News, World News and Video | hold: insufficient evidence |
| `rubtsovsk.org` | HTTP 200 |  | Официальный сайт Администрации   РУБЦОВСК | hold: insufficient evidence |
| `rustore.app` | <urlopen error [Errno -3] Temporary failure in name resolution> |  |  | hold: insufficient evidence |
| `rutube.tv` | HTTP 200 |  | ТВ Онлайн: смотреть прямой эфир, live трансляции, телепередачи онлайн - все прямые эфиры RUTUBE | hold: insufficient evidence |
| `rzd.com` | <urlopen error timed out> |  |  | hold: insufficient evidence |
| `sber.cloud` | <urlopen error [Errno -5] No address associated with hostname> |  |  | hold: insufficient evidence |
| `service-account-online.com` | <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate in cer |  |  | hold: insufficient evidence |
| `sinonim.org` | HTTP 200 |  | Синоним — ИИ онлайн, качественные нейросети | hold: insufficient evidence |
| `sobranie.info` | <urlopen error timed out> |  |  | hold: insufficient evidence |
| `stormwall.network` | HTTP 200 |  | StormWall   Reliable Protection from DDoS and Hacker Attacks | hold: insufficient evidence |
| `t-static-online.com` | <urlopen error [Errno -5] No address associated with hostname> |  |  | hold: insufficient evidence |
| `tpay.me` | HTTP 403 |  | Just a moment... | hold: insufficient evidence |
| `trademc.org` | HTTP 200 |  | Trade MC - Автоматический донат | hold: insufficient evidence |
| `unitpay.money` | HTTP 200 |  | Платежи, интернет-эквайринг, массовые выплаты, виджет и поддержка. Unitpay | hold: insufficient evidence |
| `variti.io` | HTTP 307 |  |  | hold: insufficient evidence |
| `variti.net` | <urlopen error timed out> |  |  | hold: insufficient evidence |
| `vk-cdn.com` | <urlopen error timed out> |  |  | hold: insufficient evidence |
| `vpnmentor.com` | HTTP 200 |  | Best VPNs in 2026: Tested & Reviewed by Experts | hold: insufficient evidence |
| `wb.tech` | <urlopen error timed out> |  |  | hold: insufficient evidence |
| `web-cabinet-online.com` | <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate in cer |  |  | hold: insufficient evidence |
| `web-cabinet-service.com` | <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate in cer |  |  | hold: insufficient evidence |
| `webbrowsertools.com` | HTTP 403 |  | Just a moment... | hold: insufficient evidence |
| `wildberries.tech` | HTTP 200 |  |  | hold: insufficient evidence |
| `yadisk.cc` | <urlopen error [Errno -5] No address associated with hostname> |  |  | hold: insufficient evidence |
| `yandex.am` | <urlopen error [Errno -3] Temporary failure in name resolution> |  |  | hold: insufficient evidence |
| `yandex.ge` | <urlopen error [Errno -3] Temporary failure in name resolution> |  |  | hold: insufficient evidence |
| `yandex.team` | <urlopen error [Errno -2] Name or service not known> |  |  | hold: insufficient evidence |
| `yoomoney.com` | HTTP 200 |  | Online payment acceptance service - 💼 Signing up as fast as 1 day   YooMoney | hold: insufficient evidence |
| `zsttk.net` | <urlopen error [Errno -5] No address associated with hostname> |  |  | hold: insufficient evidence |
