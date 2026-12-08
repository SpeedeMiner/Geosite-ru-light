# Stage 3 source attribution

> **Исторический срез 05.12 до demotion.** Указанные ниже 11 входов и 4604 RU не описывают текущую сборку. Сейчас 10 активных fetched inputs + дерево v2fly, DigneZzZ неактивен. Подтверждённые locked 4543 RU и local loss 1686 (37,11%): [политика и атрибуция](routing-policy.md), [полный отчёт](audit/stage-2-policy-sources-attribution.md).


The source audit is an isolated leave-one-source-out replay of the current
production filter. Baseline bytes must be reproduced before the ablation.
Measure all eleven configured external inputs plus direct v2fly extraction
and local RU contribution. Hydra omission preserves its sixteen protected
output categories. Effective losses/additions are independently checked using
the Go semantic comparator. Individual zero-loss sources are not jointly
redundant by implication.

The locked and fresh input receipts are generated separately, including
source digests, v2fly revision, typed equality and protected-category equality.
A fresh fetch failure cannot authorize demotion. No source is removed on the
basis of historical v11.21 statistics alone. See CI artifact
`geosite-source-attribution` for the current measurements.

## Verified 2026-12-05, before demotion

[CI 47525409004](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/47525409004), commit `82764a7`.
Locked baseline 4604 RU rules. Each omission yielded zero newly covered rules and identical protected categories. Percentage is unique locked loss divided by 4604 (overlapping contribution is not additive).

| Source | Locked unique loss | Locked % | Fresh unique loss |
|---|---:|---:|---:|
| runetfreedom | 142 | 3.08% | 144 |
| Hydra (RU only) | 3 | 0.07% | 3 |
| GrimBird | 32 | 0.70% | 29 |
| mvrvntn | 54 | 1.17% | 63 |
| Yularzhi | 10 | 0.22% | 10 |
| VPNyasha | 8 | 0.17% | 8 |
| Kirill | 1 | 0.02% | 1 |
| DigneZzZ | 0 | 0.00% | 0 |
| Davoyan | 127 | 2.76% | 126 |
| w1zardz | 40 | 0.87% | 32 |
| kyoresuas | 4 | 0.09% | 4 |
| v2fly direct extraction | 0 | 0.00% | 0 |
| local RU | 1683 | 36.56% | 1658 |

DigneZzZ is removed from required live and locked inputs and RU category selection. The optional corporate research path fetches its DAT, extracts exact candidate names and submits them to the same review-only inventory. Failure is nonfatal. The v2fly tree remains a build input because it determines runetfreedom category selection; direct extraction is retained until a joint ablation proves that removing both zero-unique-loss paths is safe. Individual zero loss does not prove joint redundancy.

Historical numbered archives must be replayed with their matching historical code and lock. No old release assets are altered.
