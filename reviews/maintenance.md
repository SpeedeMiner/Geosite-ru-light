# Geosite RU maintenance dossier

Report only. No rules, exclusions, State, floor or release are changed.
Merging this report does not approve a rule. Use the bound evidence directly in a reviewed policy PR; no report-only PR is required.
Known-descendant and DNS checks are bounded; absence of all possible children is not asserted.

## PARKED suffix candidates (0)

None.

## Parking and closure holds (3)

```json
[
  {
    "closure_receipts": [],
    "decision": "hold",
    "evidence_kind": "PARKED",
    "host": "cloudpayments.world",
    "last_status": "HTTP_ONLY",
    "prohibited_receipts": [],
    "reason": "service_closed_or_other_prohibited_without_current_verified_receipt",
    "state_row_sha256": "a2bf9897dd9e6b713cd057a008691b02c1bcfd4fe2a64938cc4e0facdb5569e0"
  },
  {
    "closure_receipts": [],
    "decision": "hold",
    "evidence_kind": "PARKED",
    "host": "lmru.tech",
    "last_status": "HTTP_ONLY",
    "prohibited_receipts": [],
    "reason": "service_closed_or_other_prohibited_without_current_verified_receipt",
    "state_row_sha256": "e408be758462ecf53d48a183162c8bd87878bcd0a2d66423105a7af3c7f5d388"
  },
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

## Confirmed weekly HOLD availability (7)

```json
[
  {
    "cycles": [
      {
        "asns": [
          {
            "asn": "29124",
            "evidence_sha256": "854544523738abc265a481484ec464bcc13320a012b3e9f76141e341d37eb7ec"
          },
          {
            "asn": "42742",
            "evidence_sha256": "ff87a2e18facd75aa79d0333c6756afcd2af7a2f197af1d4b75a84fe7b90d35f"
          }
        ],
        "core_snapshot_sha256": "d522b8434cb1c30b56804dac505297fd8025f3ab6e97932eb2768ee6dddeae19",
        "cycle": "2026-12-17",
        "manual_hold": true,
        "reasons": [],
        "run_id": "49975508883",
        "source_sha": "b9f0931533081d247d9de0e4824d6174de999290",
        "verdict": "ALIVE_RU"
      },
      {
        "asns": [
          {
            "asn": "3216",
            "evidence_sha256": "7e4d999bb7c7c85d1da6d2c7f6ad1f2df8d4e1820111bf1dea40051dd9208996"
          },
          {
            "asn": "34205",
            "evidence_sha256": "837694c1df170c6fa870615af669eed4e1ea2dfbbcd89f2aa6ffa66519b98668"
          }
        ],
        "core_snapshot_sha256": "b796ab361846743330fb85455425a7b2faefc0e339efc80364def2d6ab49381f",
        "cycle": "2026-12-18",
        "manual_hold": true,
        "reasons": [],
        "run_id": "50219234949",
        "source_sha": "b9f0931533081d247d9de0e4824d6174de999290",
        "verdict": "ALIVE_RU"
      }
    ],
    "decision": "hold_remains_manual",
    "evidence_age_days": 5,
    "first_observation": {
      "first_seen_at": "2026-12-05T15:18:01+00:00",
      "first_seen_quality": "retained_only",
      "first_source": "external_candidate"
    },
    "host": "cloudpayments.com",
    "note": "Verified availability is not ownership or DIRECT authorization.",
    "review_origin": "reviewedWeeklyHeldRoots",
    "state_row_sha256": "33f9a1ee34e5165a04ba66fec63f3a566de0392775a04928f64663faf8d0a72d"
  },
  {
    "cycles": [
      {
        "asns": [
          {
            "asn": "34974",
            "evidence_sha256": "56eb85bc7fa326af22095b96507106a43eecdf0be677d462c337f2303508546c"
          },
          {
            "asn": "42742",
            "evidence_sha256": "4062bbc3e39a7faa2e3577eab6e21bf30fad87fe0a145eeb57d877e358ee8dfd"
          }
        ],
        "core_snapshot_sha256": "d522b8434cb1c30b56804dac505297fd8025f3ab6e97932eb2768ee6dddeae19",
        "cycle": "2026-12-17",
        "manual_hold": true,
        "reasons": [],
        "run_id": "49975508883",
        "source_sha": "b9f0931533081d247d9de0e4824d6174de999290",
        "verdict": "ALIVE_RU"
      },
      {
        "asns": [
          {
            "asn": "12668",
            "evidence_sha256": "867254d5ca38c5b88073f63b069a6abcee70c67fd7b64133dffd23d897dfc73a"
          },
          {
            "asn": "34533",
            "evidence_sha256": "a29d8ac59cfeeb5948d63207888b816c700546527d893c15d385c00ebbd16585"
          }
        ],
        "core_snapshot_sha256": "b796ab361846743330fb85455425a7b2faefc0e339efc80364def2d6ab49381f",
        "cycle": "2026-12-18",
        "manual_hold": true,
        "reasons": [],
        "run_id": "50219234949",
        "source_sha": "b9f0931533081d247d9de0e4824d6174de999290",
        "verdict": "ALIVE_RU"
      }
    ],
    "decision": "hold_remains_manual",
    "evidence_age_days": 5,
    "first_observation": {
      "first_seen_at": "2026-12-05T15:18:08+00:00",
      "first_seen_quality": "retained_only",
      "first_source": "external_candidate"
    },
    "host": "gamestores.app",
    "note": "Verified availability is not ownership or DIRECT authorization.",
    "review_origin": "reviewedWeeklyHeldRoots",
    "state_row_sha256": "e7c12168629db1dc3041422136cc8402d7ad5af8f7303ab8dc7f2740081e2f77"
  },
  {
    "cycles": [
      {
        "asns": [
          {
            "asn": "34974",
            "evidence_sha256": "e72823b7810bc7c4f9e6d45c8524e0d07677a42313b88f88a953f19bca49530f"
          },
          {
            "asn": "42742",
            "evidence_sha256": "ba9adf45ddaa97d4119018d97b11a61c718caed359057d4eaa42b249b26a58f2"
          }
        ],
        "core_snapshot_sha256": "d522b8434cb1c30b56804dac505297fd8025f3ab6e97932eb2768ee6dddeae19",
        "cycle": "2026-12-17",
        "manual_hold": true,
        "reasons": [],
        "run_id": "49975508883",
        "source_sha": "b9f0931533081d247d9de0e4824d6174de999290",
        "verdict": "ALIVE_RU"
      },
      {
        "asns": [
          {
            "asn": "12668",
            "evidence_sha256": "350c472fa3799ea0a4f09d119f7c7caf1d645214aaf23ee2a89d7b332f34ca0a"
          },
          {
            "asn": "34533",
            "evidence_sha256": "328fae746f0d60c074596bb7bece86737932ab379c7de6b4f96b1eab22369cc9"
          }
        ],
        "core_snapshot_sha256": "b796ab361846743330fb85455425a7b2faefc0e339efc80364def2d6ab49381f",
        "cycle": "2026-12-18",
        "manual_hold": true,
        "reasons": [],
        "run_id": "50219234949",
        "source_sha": "b9f0931533081d247d9de0e4824d6174de999290",
        "verdict": "ALIVE_RU"
      }
    ],
    "decision": "hold_remains_manual",
    "evidence_age_days": 5,
    "first_observation": {
      "first_seen_at": "2026-12-05T15:18:16+00:00",
      "first_seen_quality": "retained_only",
      "first_source": "external_candidate"
    },
    "host": "ipwho.org",
    "note": "Verified availability is not ownership or DIRECT authorization.",
    "review_origin": "reviewedWeeklyHeldRoots",
    "state_row_sha256": "b347ab6d5210beaf431c3587a6627bac227cf4c7e05568b7fb320eb136877f9a"
  },
  {
    "cycles": [
      {
        "asns": [
          {
            "asn": "34974",
            "evidence_sha256": "b2127f24f4995836c0533d23035c4ffb6ff73eca8ffa4e675cdd7fdfcc5ffbad"
          },
          {
            "asn": "42742",
            "evidence_sha256": "4b929b569ce9a8a02268ef0374b634535cda9740696da843f7a296a2808714e6"
          }
        ],
        "core_snapshot_sha256": "d522b8434cb1c30b56804dac505297fd8025f3ab6e97932eb2768ee6dddeae19",
        "cycle": "2026-12-17",
        "manual_hold": true,
        "reasons": [],
        "run_id": "49975508883",
        "source_sha": "b9f0931533081d247d9de0e4824d6174de999290",
        "verdict": "ALIVE_RU"
      },
      {
        "asns": [
          {
            "asn": "12668",
            "evidence_sha256": "db25d783e3d7030dc22b2dd2401920711d2c44cf257a577351a3282a08a907ae"
          },
          {
            "asn": "34533",
            "evidence_sha256": "d6978f4fc653c06fb17dea9880946a8eb5bf5678d875a5b7ab0fdb949a0c3f54"
          }
        ],
        "core_snapshot_sha256": "b796ab361846743330fb85455425a7b2faefc0e339efc80364def2d6ab49381f",
        "cycle": "2026-12-18",
        "manual_hold": true,
        "reasons": [],
        "run_id": "50219234949",
        "source_sha": "b9f0931533081d247d9de0e4824d6174de999290",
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
    "host": "kchr.info",
    "note": "Verified availability is not ownership or DIRECT authorization.",
    "review_origin": "reviewedWeeklyHeldRoots",
    "state_row_sha256": "0293014efd4b01f027e19d1f5736c7cc839fbc828ebe10c1a30881d27eb9c5a7"
  },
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
    "evidence_age_days": 0,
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
            "asn": "29124",
            "evidence_sha256": "e83c9d2734311b624d4213a30f1edc5f14dcc7d568f03589cc9d8124a29cccda"
          },
          {
            "asn": "42742",
            "evidence_sha256": "7d00cfb574707152261e3d8b744d487b5f0bfe896a6adc3774f3e76dba84e8bc"
          }
        ],
        "core_snapshot_sha256": "d522b8434cb1c30b56804dac505297fd8025f3ab6e97932eb2768ee6dddeae19",
        "cycle": "2026-12-17",
        "manual_hold": true,
        "reasons": [],
        "run_id": "49975508883",
        "source_sha": "b9f0931533081d247d9de0e4824d6174de999290",
        "verdict": "INFRA_EXPECTED"
      },
      {
        "asns": [
          {
            "asn": "3216",
            "evidence_sha256": "8af169d65701e5d79dddaaf719800265ad1377fd0427acc1687fd939753792c9"
          },
          {
            "asn": "42610",
            "evidence_sha256": "964c9cb0865c664c2d5fbe6c18e2a13e027390781a84e35b5255f3980ab2d3d7"
          }
        ],
        "core_snapshot_sha256": "b796ab361846743330fb85455425a7b2faefc0e339efc80364def2d6ab49381f",
        "cycle": "2026-12-18",
        "manual_hold": true,
        "reasons": [],
        "run_id": "50219234949",
        "source_sha": "b9f0931533081d247d9de0e4824d6174de999290",
        "verdict": "INFRA_EXPECTED"
      }
    ],
    "decision": "hold_remains_manual",
    "evidence_age_days": 5,
    "first_observation": {
      "first_seen_at": "2026-12-05T15:20:26+00:00",
      "first_seen_quality": "retained_only",
      "first_source": "external_candidate"
    },
    "host": "online-service-account.com",
    "note": "Verified availability is not ownership or DIRECT authorization.",
    "review_origin": "reviewedWeeklyHeldRoots",
    "state_row_sha256": "6c9a2cfdb62c5b2214c355cc095df1f75675ad2361c17601a7a998e497c32e8c"
  },
  {
    "cycles": [
      {
        "asns": [
          {
            "asn": "8402",
            "evidence_sha256": "473d7584039c2e02478945a7cf16cb73a7a9ce0f71f617dba4cb3464c0c5adda"
          },
          {
            "asn": "12389",
            "evidence_sha256": "5ffd2b65be847ce656e581ca65184c354dc306b1f722809b34c843ce560328f0"
          }
        ],
        "core_snapshot_sha256": "e495b25a61a99f74a5e5a70bfd8dfbb60e0600d84cda6b221c1b755ebe809558",
        "cycle": "2026-12-21",
        "manual_hold": true,
        "reasons": [],
        "run_id": "50723064787",
        "source_sha": "c5f0ceb5b4817a9c6e10ebdc9905ca43027b8ae6",
        "verdict": "INFRA_EXPECTED"
      },
      {
        "asns": [
          {
            "asn": "12389",
            "evidence_sha256": "e4e875996d8d3f052845f78d340667a53a9217e154396127b7961dbe7131409a"
          },
          {
            "asn": "42116",
            "evidence_sha256": "00019767f434f7ed5731f6717f52ea6f9a4ac51a7163a3947146068121f2f5e4"
          }
        ],
        "core_snapshot_sha256": "51fec29a51d0d3481f6eb90985befea9c9171eefbcd93df56d333340ca90d46f",
        "cycle": "2026-12-22",
        "manual_hold": true,
        "reasons": [],
        "run_id": "50979464481",
        "source_sha": "0514f9b773d12634ae6a4ebf1c1f75212c28e49d",
        "verdict": "INFRA_EXPECTED"
      }
    ],
    "decision": "hold_remains_manual",
    "evidence_age_days": 1,
    "first_observation": {
      "first_seen_at": "2026-12-05T15:20:30+00:00",
      "first_seen_quality": "retained_only",
      "first_source": "external_candidate"
    },
    "host": "service-account-online.com",
    "note": "Verified availability is not ownership or DIRECT authorization.",
    "review_origin": "reviewedWeeklyHeldRoots",
    "state_row_sha256": "ff8ff8e27a1715d2b955ea4b6e06d5a93b719c4968cdf9566b2f9447f12c4dd7"
  }
]
```

## Unconfirmed weekly HOLD (113)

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
    "host": "ivicdn.com",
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
    "http_status": 200,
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
    "http_status": 200,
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
    "content_sha256": "d425ebf376e26949fbbb7f2f30bddfac4da23257f14ca5e7e46976fd4f2c5c8e",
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
    "content_sha256": "0969768a20cc895056c6d5f9d9f1d37815dd06e205bae6cdc2f0023b9f024624",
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
    "content_sha256": "d3b723a42680dfa2c3b7d2427e85a81c14032068a2e181ffbc2774ec9f9baba1",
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
    "content_sha256": "263559cac33863b1c33d664c0fc3f1ada318893e29656de48c19cb995797388e",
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
  "base_main": "0514f9b773d12634ae6a4ebf1c1f75212c28e49d",
  "cycle": "2026-12-23",
  "mode": "scheduled",
  "official_rolling_sha256": "a3285c5b0409cc88140ea090c2d05ce4ac461f83b4246a92b703e585d7aeea9c",
  "rolling_sha256": "a3285c5b0409cc88140ea090c2d05ce4ac461f83b4246a92b703e585d7aeea9c",
  "run_id": "51248031518",
  "state_sha256": "beb862230eae5768dd51bc73d9f758c63e48236fd551a1de942daf490968c662",
  "state_tip": "a5b33dfee8b415d13ff4fca1fff4fdc17b7751be"
}
```
