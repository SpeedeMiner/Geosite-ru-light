# Geosite RU maintenance dossier

Report only. No rules, exclusions, State, floor or release are changed.
Merging this report does not approve a rule. Review evidence and open a separate policy PR.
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
    "host": "cloudpayments.world",
    "last_status": "HTTP_ONLY",
    "prohibited_receipts": [],
    "reason": "service_closed_or_other_prohibited_without_two_verified_cycles",
    "state_row_sha256": "a2bf9897dd9e6b713cd057a008691b02c1bcfd4fe2a64938cc4e0facdb5569e0"
  }
]
```

## SERVICE_CLOSED evidence contract

```json
{
  "candidates": [],
  "note": "Two scheduled cycles with verified exact HTTPS 410, explicit shutdown text and independent strong DNS fingerprints on each of two RU ASNs; production verdict remains UNKNOWN.",
  "status": "report_only_typed_closure_receipts"
}
```

## Approved Full to suffix proposals (5+) (4)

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
      "86.license5.ispsystem.com",
      "docker-registry.ispsystem.com",
      "download.ispsystem.com",
      "license5.ispsystem.com",
      "license6.ispsystem.com",
      "my.ispsystem.com"
    ],
    "required_review": [
      "first-party ownership",
      "shared tenant/CDN scope",
      "unseen descendants",
      "semantic floor and protected categories"
    ],
    "review_scope_conflicts": [],
    "rule": "domain:ispsystem.com",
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
            "asn": "15468",
            "evidence_sha256": "647f44d8e4d43cb8ddce6621830d8f5882c9d88f2654b1a36d3140410ca63447"
          },
          {
            "asn": "33991",
            "evidence_sha256": "140d189c8cd1d238042605e60d3345e2a8ff81724da821cf09725b74c876b43f"
          }
        ],
        "core_snapshot_sha256": "a89a5bc910ca4a2a473277afb3e5e413ee45f56674cfbed7f932e5eaf8622169",
        "cycle": "2026-12-12",
        "manual_hold": true,
        "reasons": [],
        "run_id": "48979729442",
        "source_sha": "d0898ba83de95c3ddfb54673baae5a25722e1835",
        "verdict": "INFRA_EXPECTED"
      },
      {
        "asns": [
          {
            "asn": "12389",
            "evidence_sha256": "e539ef1030004ead6616124c4594668f18bae65b44fa4baae04090fdc1c58b2d"
          },
          {
            "asn": "15774",
            "evidence_sha256": "b0f269664a649812829dbe6e537610ce12ddb1ff938aacba8932948c53cb4aa2"
          }
        ],
        "core_snapshot_sha256": "e634344729fb0450078b9463144c74a28dbc7f0ec9b90df08e2d456bbf823bd1",
        "cycle": "2026-12-13",
        "manual_hold": true,
        "reasons": [],
        "run_id": "49103381990",
        "source_sha": "d7bf60634a95f63f8895004ed3e91edee8e7c221",
        "verdict": "INFRA_EXPECTED"
      }
    ],
    "decision": "hold_remains_manual",
    "evidence_age_days": 4,
    "first_observation": {
      "first_seen_at": "2026-12-05T15:20:30+00:00",
      "first_seen_quality": "retained_only",
      "first_source": "external_candidate"
    },
    "host": "service-account-online.com",
    "note": "Verified availability is not ownership or DIRECT authorization.",
    "review_origin": "reviewedWeeklyHeldRoots",
    "state_row_sha256": "804737375b26a20e9704cfa9d134bcc76d7ff958b1ad6c63d1af058ca7aaf085"
  },
  {
    "cycles": [
      {
        "asns": [
          {
            "asn": "16301",
            "evidence_sha256": "8a4a47b55c8447e5974afaf21c8f88bc966e3010de002c19b73409305da97eea"
          },
          {
            "asn": "42610",
            "evidence_sha256": "f80c93394cff3ca455e06bdfc86f04f21acbff0879f644e166d56fc74a157d1f"
          }
        ],
        "core_snapshot_sha256": "02249234dc0ead10c360783b8cc5eb584a4eb9990291b934b1f54597524615ac",
        "cycle": "2026-12-11",
        "manual_hold": true,
        "reasons": [],
        "run_id": "48791275718",
        "source_sha": "d0898ba83de95c3ddfb54673baae5a25722e1835",
        "verdict": "INFRA_EXPECTED"
      },
      {
        "asns": [
          {
            "asn": "15468",
            "evidence_sha256": "124a891e2455027b5fd073f1fa61dc539f02b0c823b5d5000ed2fd95165b4407"
          },
          {
            "asn": "33991",
            "evidence_sha256": "8d9a803614959bfbfd8949120c840779ebd9bb6de5b82c70650b06463e4e53a5"
          }
        ],
        "core_snapshot_sha256": "a89a5bc910ca4a2a473277afb3e5e413ee45f56674cfbed7f932e5eaf8622169",
        "cycle": "2026-12-12",
        "manual_hold": true,
        "reasons": [],
        "run_id": "48979729442",
        "source_sha": "d0898ba83de95c3ddfb54673baae5a25722e1835",
        "verdict": "INFRA_EXPECTED"
      }
    ],
    "decision": "hold_remains_manual",
    "evidence_age_days": 5,
    "first_observation": {
      "first_seen_at": "2026-12-05T15:20:18+00:00",
      "first_seen_quality": "retained_only",
      "first_source": "external_candidate"
    },
    "host": "web-cabinet-online.com",
    "note": "Verified availability is not ownership or DIRECT authorization.",
    "review_origin": "reviewedWeeklyHeldRoots",
    "state_row_sha256": "95d4734779e6ee2f90d1e7c07087bd90aab59a711ce66fa5368d8b2eef802acf"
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
    "host": "myip.tech",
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
    "host": "oskol.city",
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
    "content_sha256": "5b0ef9c919c43c7962f0f92b5f8851c3a4dbe30032ba2419dda08e8b5b0ef106",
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
    "content_sha256": "3c6ec659a8a42c8101678af775cf9fe04e5960d4f3d10eba27e0897d3b58aae4",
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
    "content_sha256": "a947247e12555cbe6017e3b84c9bb9986209a206e8376e8b03eef5fe4f01f31a",
    "extracted": 82,
    "filtered": {
      "already_covered": 82
    },
    "http_status": 200,
    "id": "yandex-cloud-endpoints",
    "owner": "Yandex Cloud",
    "source_health": "healthy",
    "url": "https://yandex.cloud/ru/docs/api-design-guide/concepts/endpoints"
  },
  {
    "candidates": 0,
    "content_sha256": "edfe543ce7c6ad901a9f7fa160da6106f663826d83ee2f4acc94aaa17c717c14",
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
    "content_sha256": "8c7a55a459d6841b0c7a2699ae56e91d38c16b2ad858a58672bccf8307c4ee0a",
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
  "base_main": "b9f0931533081d247d9de0e4824d6174de999290",
  "cycle": "2026-12-17",
  "mode": "scheduled",
  "official_rolling_sha256": "f1cfbf91464c06d426624d82223efcb497a549f1dd9575cccfdd0bd5579d951a",
  "rolling_sha256": "f1cfbf91464c06d426624d82223efcb497a549f1dd9575cccfdd0bd5579d951a",
  "run_id": "49975508883",
  "state_sha256": "e8426fd328c8e56c8a7dcfd8aaee5a12978c7ab6da227e400e4acdb042e8cea3",
  "state_tip": "23919a9e4c41bdfeebac50dab0a50a593d64074f"
}
```
