# Geosite RU maintenance dossier

Report only. No rules, exclusions, State, floor or release are changed.
Merging this report does not approve a rule. Use the bound evidence directly in a reviewed policy PR; no report-only PR is required.
Known-descendant and DNS checks are bounded; absence of all possible children is not asserted.

## PARKED suffix candidates (0)

None.

## Parking and closure holds (1)

```json
[
  {
    "closure_receipts": [],
    "decision": "hold",
    "evidence_kind": "PARKED",
    "host": "tinkoffmobile.com",
    "last_status": "HTTP_ONLY",
    "prohibited_receipts": [],
    "reason": "service_closed_or_other_prohibited_without_current_verified_receipt",
    "state_row_sha256": "162c29e2bc37565ff6f86e217be2920fbdd766b8a4a41bde7dea8f3cd120685d"
  }
]
```

## SERVICE_CLOSED evidence contract

```json
{
  "candidates": [],
  "note": "One scheduled cycle with verified exact HTTPS 410, explicit shutdown text and independent strong DNS fingerprints on each of two RU ASNs; production verdict remains UNKNOWN.",
  "status": "report_only_typed_closure_receipts"
}
```

## Approved Full to suffix proposals (5+) (3)

```json
[
  {
    "decision": "manual_review_only",
    "full_hosts": [
      "ip.hostux.net",
      "ip4.hostux.net",
      "ip6.hostux.net",
      "ipv4.hostux.net",
      "ipv6.hostux.net"
    ],
    "required_review": [
      "first-party ownership",
      "shared tenant/CDN scope",
      "unseen descendants",
      "semantic floor and protected categories"
    ],
    "review_scope_conflicts": [],
    "rule": "domain:hostux.net",
    "shared_zone_risk": "ownership_and_shared_tenancy_not_proven"
  },
  {
    "decision": "manual_review_only",
    "full_hosts": [
      "go.ivideon.com",
      "my.ivideon.com",
      "packages.ivideon.com",
      "ru.ivideon.com",
      "store.ivideon.com",
      "support.ivideon.com"
    ],
    "required_review": [
      "first-party ownership",
      "shared tenant/CDN scope",
      "unseen descendants",
      "semantic floor and protected categories"
    ],
    "review_scope_conflicts": [],
    "rule": "domain:ivideon.com",
    "shared_zone_risk": "ownership_and_shared_tenancy_not_proven"
  },
  {
    "decision": "manual_review_only",
    "full_hosts": [
      "edo.mig24.online",
      "epd.mig24.online",
      "kodedo.mig24.online",
      "m4d.mig24.online",
      "orgs.mig24.online",
      "sign.mig24.online"
    ],
    "required_review": [
      "first-party ownership",
      "shared tenant/CDN scope",
      "unseen descendants",
      "semantic floor and protected categories"
    ],
    "review_scope_conflicts": [],
    "rule": "domain:mig24.online",
    "shared_zone_risk": "ownership_and_shared_tenancy_not_proven"
  }
]
```

## Confirmed weekly HOLD availability (2)

```json
[
  {
    "cycles": [
      {
        "asns": [
          {
            "asn": "6856",
            "evidence_sha256": "9ea8385cec1169aeb5726e4a0c83653853e94559d89a3b02625ea65949ecebe4"
          },
          {
            "asn": "42116",
            "evidence_sha256": "990c9c650f0169333ab18ebdeb76074930ba3cc28e6fe66c352c7d152d10bf6b"
          }
        ],
        "core_snapshot_sha256": "51fec29a51d0d3481f6eb90985befea9c9171eefbcd93df56d333340ca90d46f",
        "cycle": "2026-12-22",
        "manual_hold": true,
        "reasons": [],
        "run_id": "50979464481",
        "source_sha": "0514f9b773d12634ae6a4ebf1c1f75212c28e49d",
        "verdict": "ALIVE_RU"
      },
      {
        "asns": [
          {
            "asn": "12389",
            "evidence_sha256": "0649104f6840fdc500a7442e50f4817e9a9e966c242826f9c80e5b4362f0220f"
          },
          {
            "asn": "34896",
            "evidence_sha256": "2ec3b442b693695c8c7559912eb38b947b966ec726521e6c45c0550baa5d84f3"
          }
        ],
        "core_snapshot_sha256": "199a412570947f71b25a145b94469f6c115f0cc8a2cf7626cfdde12a1625ae58",
        "cycle": "2026-12-23",
        "manual_hold": true,
        "reasons": [],
        "run_id": "51248031518",
        "source_sha": "0514f9b773d12634ae6a4ebf1c1f75212c28e49d",
        "verdict": "ALIVE_RU"
      }
    ],
    "decision": "hold_remains_manual",
    "evidence_age_days": 5,
    "first_observation": {
      "first_seen_at": "2026-12-05T15:18:20+00:00",
      "first_seen_quality": "retained_only",
      "first_source": "external_candidate"
    },
    "host": "myip.tech",
    "note": "Verified availability is not ownership or DIRECT authorization.",
    "review_origin": "reviewedWeeklyHeldRoots",
    "state_row_sha256": "c0839a3186d6902967398637ff5fc5a96128034946dda1f12fd4ee4f2c507e30"
  },
  {
    "cycles": [
      {
        "asns": [
          {
            "asn": "8359",
            "evidence_sha256": "3d63b5035318caaf0c190605dfaf7a97aa7ed906a34f9c0f939d6467b8e23c43"
          },
          {
            "asn": "39593",
            "evidence_sha256": "e6d5ea932c965d26900d149c1b68e778d395ac95333aa2cdfaba44e66b64e147"
          }
        ],
        "core_snapshot_sha256": "485f8ee437313c991b44e507deb1487f69e0fa71edba7f085b592d41f715194e",
        "cycle": "2026-12-27",
        "manual_hold": true,
        "reasons": [],
        "run_id": "52053719816",
        "source_sha": "05474b7950fc68bfb7840548f67d0ffe895213c1",
        "verdict": "ALIVE_RU"
      },
      {
        "asns": [
          {
            "asn": "29124",
            "evidence_sha256": "c4513f387fbf57dbe4db26307f52e7ebd175865335e0c0579572ad654b82e478"
          },
          {
            "asn": "39593",
            "evidence_sha256": "fd5aaa9abc56fb1e139bf6f7cfc3343d99c46aceeba5474c221aea5e6ee30441"
          }
        ],
        "core_snapshot_sha256": "5f37960681577a3dbc6d7472909e37f66075846b2b22c71f5f723f72d443fdf0",
        "cycle": "2026-12-28",
        "manual_hold": true,
        "reasons": [],
        "run_id": "52224228772",
        "source_sha": "1a59205ce2fe94144ff073fac400fa08da28cc34",
        "verdict": "ALIVE_RU"
      }
    ],
    "decision": "hold_remains_manual",
    "evidence_age_days": 0,
    "first_observation": {
      "first_seen_at": "2026-12-05T15:20:26+00:00",
      "first_seen_quality": "retained_only",
      "first_source": "external_candidate"
    },
    "host": "oskol.city",
    "note": "Verified availability is not ownership or DIRECT authorization.",
    "review_origin": "reviewedWeeklyHeldRoots",
    "state_row_sha256": "a55e4a39308ab6c9a27e826b7be509da76dd4711e5a528f77add536baad765a4"
  }
]
```

## Unconfirmed weekly HOLD (118)

```json
[
  {
    "host": "1c-fresh.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "2gis.io",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "2gis.sa",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "amediateka.tech",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "amocrm.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "app.payinrussia.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "avito.io",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "avito.net",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "cdek.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "che.tv",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "cloudpayments.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "coddy.academy",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "codeforces.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "ddos-guard.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "ddxfitness.me",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "dl-ru.hasslecdn.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "dl.hasslecdn.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "dme.aero",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "dom-kino.tv",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "drom.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "drweb.net",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "dv.team",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "dzen.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "gamestores.app",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "geomyip.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "gosuslugi.org",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "gosuslugi.rf",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "hassle.online",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "hbrd.io",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "icq.net",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "indriver.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "ip.admin.io.vn",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "ip.api.skk.moe",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "ip.teoh.io",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "ip6.admin.io.vn",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "ipshu.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "ipv6-ip.hetzner.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "ipwho.io",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "ipwho.org",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "ivicdn.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "kchr.info",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "khural.org",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "kinopoisk.net",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "kontur.extern",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "kontur.focus",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "launcher.hassle-games.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "mail.ua",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "megafon.cloud",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "mng.tl",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "mobile-vk.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "mos.city",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "moscow.ovh",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "mts.digital",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "mts.md",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "mts.online",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "mts.ua",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "myip.ai",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "myip.bg",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "myip.com.au",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "myip.foo",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "myip.now",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "myip.world",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "myip.ws",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "myip.xyz",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "nekudo.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "new.payinrussia.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "o7.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "ok.games",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "online-service-account.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "ozon.de",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "ozon.vip",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "ozoncloud.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "payselection.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "poctechcgm.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "practicum.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "redcom.net",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "rt-english.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "rustore.app",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "rutube.io",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "rutube.tv",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "rzd.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "sber.cloud",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "sber.online",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "sberzvuk.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "service-account-online.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "sinonim.org",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "sip.rosdomofon.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "sobranie.info",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "soc.fund",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "stormwall.network",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "svetofor.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "syai.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "t-cdn.net",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "t-static-online.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "tinkoff.am",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "tpay.me",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "upravel.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "variti.io",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "variti.net",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "vk-cdn.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "vpnmentor.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "wb.tech",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "web-cabinet-online.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "web-cabinet-service.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "webbrowsertools.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "wildberries.az",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "wildberries.md",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "wildberries.tech",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "www.dme.aero",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "www.drom.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "www.sberzvuk.com",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "www.tinkoff.am",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "yadisk.cc",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "yandex.am",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "yandex.ge",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "yandex.team",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  },
  {
    "host": "zenit.bank",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "external_review_tsv"
  },
  {
    "host": "zsttk.net",
    "reason": "missing_two_verified_positive_cycles",
    "review_origin": "reviewedWeeklyHeldRoots"
  }
]
```

## Official endpoint research (3)

```json
[
  {
    "host": "api.payselection.com",
    "provenance": [
      {
        "content_sha256": "f4b1f0bd73c8d55db3cd13ce8d76f4b902d5ed5625acf0a6740447de81c9854b",
        "documentation_url": "https://raw.githubusercontent.com/Payselection/Payselection-PayApp-SDK-PHP/master/README.md",
        "owner": "Payselection",
        "source_id": "payselection-sdk"
      }
    ],
    "rule": "full:api.payselection.com"
  },
  {
    "host": "gw.payselection.com",
    "provenance": [
      {
        "content_sha256": "f4b1f0bd73c8d55db3cd13ce8d76f4b902d5ed5625acf0a6740447de81c9854b",
        "documentation_url": "https://raw.githubusercontent.com/Payselection/Payselection-PayApp-SDK-PHP/master/README.md",
        "owner": "Payselection",
        "source_id": "payselection-sdk"
      }
    ],
    "rule": "full:gw.payselection.com"
  },
  {
    "host": "webform.payselection.com",
    "provenance": [
      {
        "content_sha256": "f4b1f0bd73c8d55db3cd13ce8d76f4b902d5ed5625acf0a6740447de81c9854b",
        "documentation_url": "https://raw.githubusercontent.com/Payselection/Payselection-PayApp-SDK-PHP/master/README.md",
        "owner": "Payselection",
        "source_id": "payselection-sdk"
      }
    ],
    "rule": "full:webform.payselection.com"
  }
]
```

## Source health (10)

```json
[
  {
    "candidates": 0,
    "content_sha256": "ce5313f7cc58a5083df7ddd484e354bc8c3d6bb3f280e84450841a53d9a9a9e0",
    "extracted": 57,
    "filtered": {
      "already_covered": 57
    },
    "http_status": 304,
    "id": "kaspersky-network",
    "owner": "Kaspersky",
    "source_health": "healthy",
    "url": "https://support.kaspersky.com/KESWin/11.4.0/ru-RU/202507.htm"
  },
  {
    "candidates": 0,
    "content_sha256": "22382e6a903848ebca161d6c2e799a8d9a3b889ae29f18d4a93a5020af269fc8",
    "extracted": 6,
    "filtered": {
      "forbidden_or_compact": 5,
      "reserved_or_sandbox": 1
    },
    "http_status": 304,
    "id": "diadoc-api",
    "owner": "Kontur",
    "source_health": "healthy",
    "url": "https://developer.kontur.ru/doc/diadoc-api/howtostart/integration.md"
  },
  {
    "candidates": 0,
    "content_sha256": "2c6fe59effbb01673812e1e8dff08d57c756a5b4ebb34f3fb91284f80ee371b0",
    "extracted": 6,
    "filtered": {
      "forbidden_or_compact": 6
    },
    "http_status": 304,
    "id": "diadoc-auth",
    "owner": "Kontur",
    "source_health": "healthy",
    "url": "https://developer.kontur.ru/doc/diadoc-api/authentication.md"
  },
  {
    "candidates": 0,
    "filtered": {},
    "id": "ozon-oauth",
    "owner": "Ozon",
    "reason": "redirect_limit",
    "source_health": "degraded",
    "url": "https://docs.ozon.ru/api/oauth-and-apps/"
  },
  {
    "candidates": 0,
    "content_sha256": "f0574e8cc7c2013b6ab6a2c24636e03eb46f494366792232ff7b408fa6075f60",
    "extracted": 1,
    "filtered": {
      "forbidden_or_compact": 1
    },
    "http_status": 200,
    "id": "yookassa-api",
    "owner": "YooKassa",
    "source_health": "healthy",
    "url": "https://yookassa.ru/developers/using-api/interaction-format"
  },
  {
    "candidates": 0,
    "content_sha256": "761259604acc61c8601007182f77aabb5a115a70a55eb6d77b04a3973f15ec2a",
    "extracted": 81,
    "filtered": {
      "already_covered": 81
    },
    "http_status": 200,
    "id": "yandex-cloud-endpoints",
    "owner": "Yandex Cloud",
    "source_health": "healthy",
    "url": "https://yandex.cloud/ru/docs/api-design-guide/concepts/endpoints"
  },
  {
    "candidates": 0,
    "content_sha256": "4487e87952271bb8bdf4e1ba2cd38755e3b704ff3468c839ee6598a82211d26b",
    "extracted": 6,
    "filtered": {
      "already_covered": 5,
      "forbidden_or_compact": 1
    },
    "http_status": 200,
    "id": "yandex-cloud-regions",
    "owner": "Yandex Cloud",
    "source_health": "healthy",
    "url": "https://yandex.cloud/ru/docs/overview/concepts/region"
  },
  {
    "candidates": 0,
    "content_sha256": "3e7271eec7af1b4534d27ac420c0044a8ac8e40f528e84b4d1c3671391339a46",
    "extracted": 1,
    "filtered": {
      "already_covered": 1
    },
    "http_status": 304,
    "id": "drweb-update",
    "owner": "Dr.Web",
    "source_health": "healthy",
    "url": "https://cdn-download.drweb.com/pub/drweb/esuite/13.0.1/documentation/html/ru/appendices/app_repository_general.htm"
  },
  {
    "candidates": 0,
    "content_sha256": "b1b69880a46144eb2f6132936f106c369dd758b1d967ef188642578c65c7a4c0",
    "extracted": 3,
    "filtered": {
      "forbidden_or_compact": 3
    },
    "http_status": 200,
    "id": "cloudru-iam",
    "owner": "Cloud.ru",
    "source_health": "healthy",
    "url": "https://cloud.ru/docs/lts/ug/topics/faq__api-request"
  },
  {
    "candidates": 3,
    "content_sha256": "f4b1f0bd73c8d55db3cd13ce8d76f4b902d5ed5625acf0a6740447de81c9854b",
    "extracted": 3,
    "filtered": {},
    "http_status": 304,
    "id": "payselection-sdk",
    "owner": "Payselection",
    "source_health": "healthy",
    "url": "https://raw.githubusercontent.com/Payselection/Payselection-PayApp-SDK-PHP/master/README.md"
  }
]
```

## Input provenance

```json
{
  "attempt": "1",
  "base_main": "1a59205ce2fe94144ff073fac400fa08da28cc34",
  "cycle": "2026-12-28",
  "mode": "scheduled",
  "official_rolling_sha256": "7e5df388da78dbb87cc64a736fec0790ef0e1aabbcc55ae7ce880e397cf0b0f1",
  "rolling_sha256": "7e5df388da78dbb87cc64a736fec0790ef0e1aabbcc55ae7ce880e397cf0b0f1",
  "run_id": "52224228772",
  "state_sha256": "e658e2280142abb827f75de0c0c42239a0dd9aab0db9f1633ccb08c55fc35aa7",
  "state_tip": "393015f2ff1179ab4774e10dcf9762f38cc17b2c"
}
```
