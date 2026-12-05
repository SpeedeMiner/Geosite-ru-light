# ICQ / parking audit — evidence collection (2026-12-05)

Scope: rolling Light DAT, 18 categories, explicit domain/full rules and the pinned quarantine snapshot; no requests within the 18 compacted RU roots. This is a read-only research stage, not an exclusion approval. The existing release gate and production workflow are unchanged.

The isolated PR workflow validates the rolling checksum, materializes verified locked input bytes, records matching source categories and selected manifest membership, and probes public HTTPS addresses using strict certificate and hostname verification. Redirects are bounded and re-resolved; no HTTP downgrade, private addresses, or credentials. Every result includes rule type, category, DNS, HTTP response, redirect hops, IP, and page markers when available.

A timeout, certificate failure, restricted response, empty page, or generic lander alone is not proof of retirement. Even a strong parking/expiry marker is a candidate for separate review; a suffix must be checked for active descendants and shared infrastructure. The audit does not establish registration expiry through RDAP, nor comprehensively enumerate unseen descendants. The initial inventory uses one GitHub runner vantage; regional/VPN confirmation and registry-level evidence are required before disputed removals.

No routing change, auto-promotion, publication, or quarantine state write is authorized by this stage. Existing normal PR CI remains required. Results will be in the PR Actions artifact; an incomplete run must not be interpreted as a full audit.

## Completed first pass: run 47557302532

- 5,720/5,720 unique scheduled targets attempted; 18 categories, RU 4,604.
- 53 published ICQ suffixes, all present in selected Runetfreedom mailru/category-ru/mailru-group and Yularzhi category-ru; 48 use 178.237.20.20 with hostname mismatch, two return strict 200 (icq.com / icq.im), two recursive NXDOMAIN (icq.lt / icqmail.net), icqmail.com redirects to www.mail.ru. No explicit children of those 53 in the published DAT.
- icq.net is not published and not found in locked sources; retain its existing HOLD, not an exclusion approval.
- ads.icq.com occurs in selected inputs and is covered by icq.com; icq.ru is within the intentionally compacted ru root and remains untouched.
- 469 source occurrences include unselected categories; do not treat them as 469 effective rules.
- Five expiry pages (strict HTTPS 200): showmyip.biz, showmyip.live, showmyip.site, t-atm.org, whoer.live. Two submitted finance IDNs timed out in recursive DNS; no deletion authority. metricreport.ispsystem.net has a weak default-nginx signal, not retirement proof.
- The ICQ exception is independent of unregistered-domain policy, exact suffix inventory only; it permits exactly 53 typed losses and blocks restored subtree coverage. No substring matching or BLOCK additions. Expected RU count with identical inputs: 4,551.
- Expiry candidates remain unchanged pending independent follow-up. The first-pass result is from a single runner, not proof of universal reachability.

### Reviewed ICQ suffix inventory

- `domain:goicq.org`
- `domain:icq-download.com`
- `domain:icq-mobile.com`
- `domain:icq-online.com`
- `domain:icq-phone.com`
- `domain:icq-phone.org`
- `domain:icq.asia`
- `domain:icq.at`
- `domain:icq.biz`
- `domain:icq.com`
- `domain:icq.de`
- `domain:icq.eu`
- `domain:icq.fr`
- `domain:icq.im`
- `domain:icq.lt`
- `domain:icq.mobi`
- `domain:icq.org`
- `domain:icq.sg`
- `domain:icq2mobile.com`
- `domain:icq5.com`
- `domain:icqanywhere.com`
- `domain:icqbrasil.com`
- `domain:icqbrazil.com`
- `domain:icqchat.com`
- `domain:icqflirting.com`
- `domain:icqgame.com`
- `domain:icqgames.com`
- `domain:icqkids.com`
- `domain:icqmail.com`
- `domain:icqmail.net`
- `domain:icqonline.com`
- `domain:icqpassword.com`
- `domain:icqpeople.com`
- `domain:icqservers.com`
- `domain:icqservice.com`
- `domain:icqsupportteam.com`
- `domain:icqsystem.com`
- `domain:icqsystems.com`
- `domain:icqtoday.com`
- `domain:icqtutor.com`
- `domain:icqvideo.com`
- `domain:mailicq.org`
- `domain:mirandaicq.com`
- `domain:mobile-icq.com`
- `domain:mobileicq.com`
- `domain:xn-----6kc7adj0c9esa.com`
- `domain:xn----7sbaba0dc6cdn7cxcj.com`
- `domain:xn----7sbabae2a0bnvtsfr4loc.com`
- `domain:xn----7sbbab6bregnh7b8if5b.com`
- `domain:xn----7sbbamm1bv2bh7i.com`
- `domain:xn----8sbaroledu6bi7j.com`
- `domain:xn----8sbeoy5bze.com`
- `domain:xn--80aqcf7a6do.com`

Evidence: [audit artifact](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47557302532/artifacts/15948711590), [original CI](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47557302457).

## Repeated network and registry review (runs 47558305977 / 47558306024)

Both jobs succeeded; the ICQ-only build produced 4,551 RU rules, 18 categories,
160 Python tests and 222 DAT/SRS/MRS golden assertions. No additions.

The repeated 5,720-target audit identified the same five strict HTTPS expiry
pages; all seven follow-up names are explicit published RU suffix rules with
no explicit published child rules, and none is in the local lists or approved
manifest. Registry RDAP returns 200 for all seven: this is a parked/expired
service decision, **not** non-registration. The user requested removal of
confirmed parking/expiry outside the compact roots, even before deletion
from the registry.

| Rule | Evidence from second pass | Decision |
|---|---|---|
| domain:showmyip.biz | HTTPS 200 on apex/www; 104.219.250.37 and 203.161.32.252; Parity lander SOA, mail has same A records, no MX | exclude |
| domain:showmyip.live | same Parity evidence | exclude |
| domain:showmyip.site | same Parity evidence | exclude |
| domain:whoer.live | same Parity evidence | exclude |
| domain:t-atm.org | HTTPS 200, title Истёк срок регистрации домена, 193.17.93.93; www/mail NXDOMAIN, no apex MX | exclude |
| domain:xn--b1aechhj6bof8g5a.site (взятькредит.site) | explicit user-supplied expiry page, DNS SERVFAIL, NS ns1/ns2.expired.reg.ru, RDAP 200 | exclude |
| domain:xn--d1abkf4ap.fun (кредит.fun) | DNS SERVFAIL, same registrar expiry delegation and RDAP 200; no web response confirmed | exclude based on explicit registrar expiry delegation |

The two finance IDNs appear in selected Runetfreedom category-ru,
category-bank-ru and tbank-ru and Yularzhi category-ru. The new inventory
also checks selected locked source inputs, including generated v2fly corporate
rules, for explicit hidden children under all seven parking candidates. Any
unreviewed explicit source child blocks the audit. The policy does not
enumerate arbitrary unseen subdomains; t-atm.org has DNS nameserver labels,
not separate published routing rules. The exclusion is based on the published
routing scope and the observed parked state. Revisit if legitimate service
returns. The two Reg.ru IDNs were not independently fetched by HTTPS.
No inference of retirement is made from TLS failure, WAF, generic lander
path, timeout or shared parking IP alone.

The reviewed loss policy is narrowly typed: 53 ICQ + 7 parking/expiry
RootDomain rules only. U-label aliases are rejected on import but do not
authorize additional semantic losses. Expected RU: 4,544. Other categories,
18 compact roots, preexisting unregistered list, approved Full hosts and
client profiles remain unchanged. metricreport.ispsystem.net is retained.

Follow-up: https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47558305977/artifacts/15948314788

## Complete ICQ source-group cross-check

The first pass matched 53 published names by textual alias. Cross-checking
all 5,720 network rows against the common legacy IP 178.237.20.20 and the
pinned v2fly source revealed two additional explicit published RU suffixes:
`domain:ciciq.net` and `domain:mirabilis.com`. Both returned TLS hostname
mismatch at that address; crucially, both appear under **ICQ (deprecated)**
in [v2fly's pinned mailru-group](https://github.com/v2fly/domain-list-community/blob/777d056afe68b2643c1ef15f80e7bde3dfa149b1/data/mailru-group).
The explicit source group has 56 names, including icq.ru, which is not an
explicit rule and must remain covered by the protected compact ru suffix.
All 55 other names are in the reviewed retirement registry. ads.icq.com
is covered by icq.com, not a separate published loss. The audit now checks
exact equality between the pinned deprecated group outside compact roots
and the reviewed registry. This closes the substring-only inventory gap.

Final proposed delta: 55 ICQ + 7 parked/expired suffixes = 62 removals,
0 additions, 4,542 RU rules with the same inputs. The earlier 53/60 counts
are historical stages, not the final policy. The original 18 categories
and 18 compacted roots must remain unchanged.

## Registrar parking DNS extension

The completed improved audit (run 47559455159, artifact
[15949088075](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47559455159/artifacts/15949088075))
again attempted 5,720/5,720 hosts and found no explicit selected source
children under the seven previously reviewed parking candidates.
It identified 14 names with parking IP or registrar NS signals.
Five additional names share 193.17.93.93 but have 403, 502 or ordinary
200 responses: billapp.org, posl-t.org, srv-hub.org, t-avia.org and
t-tps.org. They remain unchanged; shared IP alone is not grounds for removal.

Two more explicit RU suffixes have both ns1.expired.reg.ru and
ns2.expired.reg.ru in their DNS NS answers and no explicit published children:
- `domain:xn--90aifd0az.shop` (бизнес.shop): A/AAAA unresolved, NS response NOERROR.
- `domain:xn--h1ao.site` (ип.site): AAAA 2a00:f940:4::10, strict HTTPS transport failure,
  NS response NOERROR.

Neither is present in the local RU/BLOCK lists, approvals or external review
ledger. Both are proposed as registrar-expiry exclusions, subject to
independent follow-up NS/RDAP confirmation and the explicit selected-source
child check. A failure in either check prevents final approval. The previous
62-loss stage is superseded by 55 ICQ + 9 parked/expired suffixes = 64
proposed typed losses; expected RU count 4,540, 18 categories, zero additions.
