# Эксплуатационный runbook

Для оператора Light. Не выполнять команды записи без авторизации. Ниже read-only checks и условия для отдельных ручных действий. Нормальный режим daily; не запускать новые VPN или apply ради документации.

## Постоянное неблокирующее наблюдение (с 15 декабря 2026)

Временный семидневный benchmark Контура 3 закрыт досрочно; календарный запрет merge отменён. История и открытые сценарии: [журнал проекта](audit/progress.md). Исправление → отдельная ветка → обязательные тесты и CI → merge по технической готовности → ближайший штатный schedule → read-only наблюдение. A/B на одинаковых входах и сопоставимых условиях только при изменениях производительности/ресурсов; не требовать новый календарный период.

Единственный постоянный ChatGPT-монитор «Контроль Geosite RU» — ежедневно 21:00 UTC+5, без записи в репозиторий или запуска production. Cron 05:00 UTC+5; поздний/идущий запуск PENDING, оценивать watchdog и историю. Проверять jobs, источники, discovery, очередь/возраст, VPN budget/evidence/State, promotion и пропуски, semantic gate, publish/no-op, DAT/SRS/MRS и 81/81, journal/ACTIVE/recovery, wall/runner time и ресурсы по доступным receipts. Отсутствующие измерения — UNKNOWN, не ноль. Норма — краткий результат; отклонение — причина, последствия, evidence и минимальное исправление. Не создавать ежедневные записи об успехе. Ни один технический gate, независимые циклы/ASN, TLS/canary, VPN cap, atomic CAS или fail-closed не отменён.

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


### Durable reviewed input storage (Incident #129, P1/P2)

The owner selected the public service prerelease `locked-inputs-cas` in this repository. It is separate from `latest-optimized`, numbered releases and the `release` branch. No external VPS, private repository or mount is required. The service release contains `sha256-<digest>` assets for exact payloads and one deterministic ZIP of the v2fly data tree plus LICENSE. A canonical `lock-<SHA256 of exact lock bytes>.json` manifest binds source sizes and SHA-256 and the tree pack identity. Restoration also recomputes the locked tree fingerprint, checks all names, sizes and SHA-256, and screens common credential signatures. Public reads require no secrets; only the trusted main manual workflow has a write token. Raw credentials, VPN material and runtime evidence are forbidden.

Ordinary locked builds and Auto-Promotion resolve verified local snapshot → Release CAS → pinned upstream → fail closed. Only absence of the exact manifest allows fallback for an unchanged lock; a referenced 404, corrupt asset, invalid manifest or other transport failure is fatal. A changed lock must be read back from durable CAS even if a local snapshot is available. Live discovery/LKG freshness and semantic/promotion gates remain independent. The existing local archive and filesystem CAS remain available for explicit offline recovery and disposable tests, not as an admission substitute in PR CI.

**Initial deployment after merge:** run `gh workflow run locked-inputs-cas.yml --repo SpeedeMiner/Geosite-ru-light --ref main` (Actions → Seed locked inputs CAS → Run workflow, main, empty candidate). The isolated workflow uses the standard GITHUB_TOKEN with contents:write, checks out exact main, seeds only the exact locked inputs and publishes the manifest last, never overwriting existing assets. The writer readback and a separate read-only runner's public readback (no upstream fallback, no token passed to the reader) must both succeed before the workflow reports success. A future lock-changing PR requires a manual trusted main run with `-f candidate=<exact PR HEAD SHA>` before its passive CI can admit the lock. Only the candidate lock data is fetched; no PR code executes in the writer. The proposal remains non-authorizing; semantic review and branch protection still apply.

The 2 GiB / 900-asset cap includes manifests and uploaded objects; an upload that would exceed either limit fails closed. On ingestion or verified re-seeding, the writer deletes only object assets at least seven days old that are not referenced by any admitted manifest or the pending snapshot. All admitted manifests and referenced objects are retained for reproducibility. A malformed or incomplete inventory blocks cleanup. No production release, State, ACTIVE or benchmark changes are involved. Runner-local rehearsal demonstrates no-op replay, not persistence across runners; the first real seed and independent subsequent locked build must be verified after merge.
