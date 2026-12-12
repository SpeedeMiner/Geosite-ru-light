# Эксплуатационный runbook

Для оператора Light. Не выполнять команды записи без авторизации. Ниже read-only checks и условия для отдельных ручных действий. Нормальный режим daily; не запускать новые VPN или apply ради документации.

## 1. Проверка состояния и CI

```sh
repo=SpeedeMiner/Geosite-ru-light
gh api "repos/$repo/branches/main" --jq .commit.sha
gh api "repos/$repo/branches/automation/domain-verification-state" --jq .commit.sha
gh run list --repo "$repo" --branch main --limit 10
gh release view latest-optimized --repo "$repo" --json tagName,body,assets
gh variable list --repo "$repo"
```

Последняя команда требует соответствующих прав; не выводить secrets/tokens. Проверить run event, head SHA, conclusion и отдельные jobs, а не только зелёный значок. Для конкретного run:

```sh
gh run view RUN_ID --repo "$repo" --json event,headSha,status,conclusion,jobs
gh run view RUN_ID --repo "$repo" --log-failed
```

RUN_ID заменить реальным ID. Отчёты: geosite-live-source-observations, geosite-ru-main-blocked-update-review, weekly-vpn-effective-plan, weekly-vpn-shard-N, auto-promotion-review, geosite-approved-release-N (N — номер попытки workflow, а в weekly-vpn-shard-N — индекс батча). Проверять run/SHA/attempt и digests; не смешивать артефакты разных циклов. Полные domain lists и logs не публиковать без необходимости.

## 2. Диагностика по симптомам

| Симптом | Что проверить |
| --- | --- |
| Daily не стартовал | Cron 00:00 UTC, очередь concurrency, фактический schedule event и GitHub status; задержка не равна пропуску |
| Tier-2 cached или source error | Freshness, source receipts, LKG age/hash; не менять lock ради обхода; live publish blocked |
| Review pending | Research DAT vs approved projection, semantic report, PR60; штатное удержание, не failure |
| No-op | Bundle identity и actual delivery, не только DAT checksum; promotion no eligible отдельно |
| VPN failure | shard plan, budget summary, pre/post canary, ASN metadata, cleanup; не считать host dead по degraded/incomplete |
| Collector incomplete | complete/utls_complete, expected partition, errors/skipped, source provenance; quarantine must not write |
| Stale state | schema2, daily_plan.cycle_key UTC, row timestamps, state tip; не backdate |
| Cap / hold | auto-promotion-review, prior usage, reasons, policy conflicts; не увеличивать caps автоматически |
| Delivery failure | Seal, rolling asset digests, GitHub vs CDN actual bytes, retry history; не blind rollback |
| Incident issue | schedule-alert only schedule/full failure/cancelled; ordinary manual и publish-only проверять отдельно; закрывать после подтверждения восстановления |

## 3. Ручные режимы и пауза

[Workflow UI](https://github.com/SpeedeMiner/Geosite-ru-light/actions/workflows/blank.yml). Перед ручной операцией проверить refs, active runs, actual repository variable, current UTC state and intended outcome. Значения inputs:

| Цель | full_weekly_run | promotion_publish_only | Риски |
| --- | --- | --- | --- |
| Ordinary locked | false | false | May apply current saved evidence; post-P0.2 live run не подтверждён |
| Full rehearsal | true | false | VPN и state write; promotion dry-run; rolling DAT equality |
| Recovery publication | false | true | Новый locked build, strict gate; не просто retry old ZIP, numbered guard остаётся |
| Invalid | true | true | Build fails |

Pause automatic apply: уполномоченный оператор может установить AUTOPROMOTION_MODE в dry-run (или иное значение, отличное от точного apply). Это не отменяет уже начавшийся run и не останавливает обычный publish/state update. Проверить сохранение переменной и отсутствие active applying run. Resume только после сверки receipts/state/release; восстановление прежнего значения — отдельное разрешённое действие. Не выполнять live verification с устаревшим snapshot или без явного разрешения.

## 4. Частичная транзакция

```mermaid
flowchart TD
    A["Validation and sealed bundle"] --> B{"Main push confirmed"}
    B -->|No| C["Check refs; no terminal mark"]
    B -->|Yes| D{"State push confirmed"}
    D -->|No| E["Pause and reconcile receipt"]
    D -->|Yes| F{"Publication and delivery verified"}
    F -->|No| G["Compare receipt, refs, bundle and channels"]
    F -->|Yes| H["Completed"]
```

- Main failed: verify both refs; no terminal marking. Main advanced/state failed: pause, inspect receipt introducing commit, state tip and exact state_row_sha256, operations and terminal status. Do not force push, fabricate evidence, delete receipt or blindly rerun. Reconciliation requires separate reviewed operational procedure; no automatic multi-ref rollback.
- Main/state succeeded, delivery failed: check applied_commit in state, receipt validated_dat_sha256/validated_bundle_sha256, artifact applied_state_commit and publication field. Verify rolling SHA and public files. A publish-only run is a new locked build; it does not explicitly bind to old promotion receipt (T02). Compare candidate SHA and bundle against intended receipt before authorized publication, account for current main changes and numbered guard. If not identical, stop and review. No fully automated receipt-bound repair command is provided.
- Recovery to older release: [stage numbered assets](release-recovery.md), inspect routing losses and independently pinned hashes. Staging is read-only for GitHub. Production rollback is separate authorization and cannot bypass semantic floor/gate.

## 5. Проверка файлов и воспроизводимость

В пустой временной директории (пример rolling, для pinned recovery использовать numbered registry):

```sh
gh release download latest-optimized --repo "$repo" \
  --pattern geosite_RU.dat --pattern geosite_RU.dat.sha256sum
sha256sum --check --strict geosite_RU.dat.sha256sum
```

Rolling sidecar проверяет согласованность, не является независимым trust anchor. Для проверки CDN использовать sealed manifest того же validated run; [delivery verifier](../tools/verify_geosite_distribution.py) требует BUNDLE_SHA, GITHUB_REPOSITORY и соответствующий контекст. Не скачивать mutable CDN manifest как независимое доказательство. [Reproducible build](reproducible-build.md), [numbered recovery](release-recovery.md).

## 6. Проверки разработчика

В отдельном checkout с Go из go.mod (1.26.10 на срезе), подготовленными Python dependencies, без production env и GH write credentials:

```sh
python3 -m unittest discover -s tools -p 'test_*.py'
go test ./...
(cd tools/utls-probe && go test -mod=readonly ./...)
```

Это локальные unit tests, не полная release validation. Полный CI проверяет DAT/SRS/MRS golden и SRS/MRS round-trip, gate, input lock, receipts и publisher. Не запускать apply_auto_promotion.py с production env для тестирования документации. [Матрица тестов](audit/stage-3-architecture.md#7-test-coverage-and-observed-production).

## 7. Ограничения и дальнейшее усиление

T01 live manual evidence gap; T02 receipt binding publish-only; T03 partial reconciliation; T04 произвольные IDN U-label/ACE; T05 legacy pilot branch asymmetry; T06 manual alert gap; T07 weekly names; T08 внешняя wrapper assurance. Подробности и приоритеты [в аудите](audit/stage-3-architecture.md#8-findings-and-priority-queue-technical-audit). Эти предложения не реализованы изменением документации. Отдельный кодовый PR и regression tests при необходимости.

### Incident #129: retirement of VPNyasha (P0, 2026-12-12)

The upstream returned 404 and its LKG did not match the pinned digest. Remove only the retired source from the live registry, lock and build consumers; keep the other nine revisions unchanged. Old cache files are not inputs. Require passive PR CI with strict semantic gate against rolling and independent v11.5 floor, exact archive replay and all format checks before merge. Do not substitute LKG for locked bytes, reset State, mutate ACTIVE or replace the source. Contour 3 observations remain unchanged; label the source-set change as an isolated operational factor. A paired ten-versus-nine benchmark is NOT COMPARABLE; do not substitute rolling or LKG.


### Durable reviewed input storage (Incident #129, P1/P2 proposal)

The existing verified private archive is the seed format. An owner-controlled persistent private filesystem can be populated with `python3 tools/geosite_input_archive.py ingest-store ARCHIVE STORE`; its content-addressed objects use SHA-256 filenames, and a canonical manifest keyed by the exact reviewed lock SHA-256 binds provenance and per-file sizes/digests, including the v2fly data tree and LICENSE. Re-ingestion deduplicates exact bytes; the total store is capped at 2 GiB and no automatic eviction is permitted. `restore-store STORE DESTINATION` independently checks every object and the reviewed lock/tree before exposing the snapshot.

Resolution for ordinary locked builds and promotion worktrees: verified restored local snapshot (optional `GEOSITE_LOCKED_SNAPSHOT_DIR`), then persistent private store (`GEOSITE_DURABLE_INPUT_DIR`), then pinned upstream, otherwise fail closed. A present corrupt snapshot or manifest is fatal; a missing exact snapshot is not a license to use LKG or replace the lock. PRs changing the lock must verify the durable store itself. The lock proposal remains non-authorizing. Live discovery and Tier-2 LKG freshness remain independent.

**Rollout prerequisite:** private persistent storage must be provisioned and the exact reviewed set seeded/read back. The public Git branch and public release assets are not acceptable for the unreviewed raw upstream corpus; public repository visibility is not redistribution permission. GitHub-hosted ephemeral runner paths, caches and expiring artifacts are not durable storage. This PR does not provision a private mount or redistribute the actual upstream inputs. Until that prerequisite and CI/replay acceptance are met, do not merge or claim operational durability. Repository license metadata is only preliminary: GPL-3.0 Runetfreedom; MIT Hydra, w1zardz, Kyoresuas, v2fly; no detected license for GrimBird, Kirill, Davoyan; NOASSERTION for mvrvntn and Yularzhi. Confirm actual pinned revision licenses, notices and derived corpus obligations before redistribution or durable retention. Never put credentials, VPN material or runtime evidence in the store.

#### Durable storage acceptance and access isolation (2026-12-12)

Do not configure the owner-private persistent mount on a runner executing arbitrary PR code. The current GitHub-hosted read-only PR lane is for disposable rehearsal, not private-store access. A lock-changing PR remains blocked until a trusted, separately provisioned readback mechanism is available; do not bypass the guard with a temporary CAS. The mount path variable alone is not a backend or authorization. Keep the approved current lock and ordinary live freshness independent. If a new lock is pushed directly, the push build compares `github.event.before` and requires durable readback before publication; the workflow cannot itself enforce branch protection against a user who changes or bypasses CI.

For an authorized private store, use the existing `ingest-store` and `restore-store` commands with a pre-provisioned parent directory, check the expected lock SHA, preserve source-license notices, and verify restore from a separate trusted runner/session. Do not upload raw payloads, private archives, credentials or environment dumps to public Actions artifacts. The temporary PR no-op promotion rehearsal tests all existing validation gates and sealed binary equality without remote refs; it does not activate or simulate a production transaction. Diagnose source-specific checksum mismatch separately from invalid/missing objects. A missing repository observation means no longer publicly accessible (HTTP 404), not proof of deletion rather than privatization.
