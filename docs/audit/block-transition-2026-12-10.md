# Reviewed BLOCK transition — 2026-12-10

## Incident
Main commit `afb2f2583570a57743f293b5d4ef9a2b080c5b8e` intentionally removed twelve suffix rules from `local/block.txt`. [Run 48510799553](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48510799553) built a valid DAT but was rejected at the semantic gate: BLOCK 44 → 32; RU 4543 → 4543; other sixteen categories unchanged. No publication or State update occurred. [Rejected candidate](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/48510799553/artifacts/16385771178).

## Policy
The user authorized fixing publication with those deletions retained. Replace the one-off Crashlytics addition exception with an explicit directional typed approval registry in `release_policy.go`: the historical exact Crashlytics addition plus the twelve exact suffix deletions. Both rolling and immutable floor checks remain mandatory; a historical baseline can require several reviewed transitions together. No arbitrary local BLOCK change, opposite-direction restoration, rule-type conversion, opaque change or Hydra delta is authorized. Crashlytics exact protection, RU policy, promotion isolation and delivery gates remain unchanged. Future BLOCK changes require an explicit reviewed policy entry and CI, not merely editing local/block.txt. The historic v11 BLOCK policy review is superseded only for the specific approved transitions.

## Acceptance
CI must demonstrate the actual 44 → 32 transition against rolling and the historical floor, all format round trips and tests, then production publish/delivery 81/81 or a documented failure. This entry records the design and incident, not a claimed successful deployment.

## Additional reviewed transition — 2026-12-28
The user approved adding `domain:ipify.org` to `local/block.txt` as an IP-checker block rule. The directional typed approval registry allows this exact suffix addition only; it does not authorize other `BLOCK` changes, type conversions, or removals. CI must still validate the transition against the rolling release and immutable floor.
