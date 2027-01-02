# Действующая архитектура CI/CD

Источник истины — [действующий workflow](../.github/workflows/blank.yml); [техническая сверка e281cb85](audit/stage-3-architecture.md) — историческая. Имена `weekly-*`, `weekly_*`, `full_weekly_run` и `FULL_WEEKLY_RUN` сохранены для совместимости: цикл ежедневный, cron `17 1 * * *` (01:17 UTC, 06:17 UTC+5); дата цикла UTC, не понедельник. Production concurrency: общий group, `queue: max`, `cancel-in-progress: false`; PR — отдельный group на PR. Очередь ограничена GitHub, фактический старт может задерживаться.

```mermaid
flowchart TD
    H["recovery (schedule or explicit)"] -->|schedule idle only| B["build: inputs, tests, gate, formats"]
    B --> P["publish if allowed and changed"]
    P --> D["post-publish"]
    B --> F["publication-check"]
    P --> F
    D --> F
    B --> C["corporate-audit"]
    B --> O["official-endpoints"]
    B --> R["weekly-review if pending"]
    B --> V["weekly-vpn-plan"]
    C --> V
    O --> V
    V --> T["weekly-vpn-reserve (trusted main)"]
    B --> K["weekly-vpn-kit"]
    T --> M["weekly-vpn-measure"]
    K --> M
    M --> L["weekly-vpn-collect"]
    L --> Q["weekly-vpn-quarantine"]
    Q --> A["auto-promotion"]
    F --> A
    A --> W["Journal, atomic main/state CAS, rolling delivery"]
```

Упрощённый граф daily-цикла: не все стрелки обозначают полный список `needs`. PR/push/ordinary manual начинают с build при skipped recovery; explicit recovery и schedule с не-idle disposition не запускают новую сборку. Дополнительные maintenance и metrics jobs не разрешают публикацию. Точные зависимости и guards — в workflow.

| Mode | Build | Corporate / VPN | State | Publish | Auto-Promotion |
| --- | --- | --- | --- | --- | --- |
| Schedule main | Recovery first; live projection only if idle | Да / full | Plan binding/backlog до VPN; verified evidence | Rolling-only, fresh/gated | Apply либо dry-run |
| Push main | Locked | Нет | Нет | Gated; numbered условно | Нет |
| PR | Locked | Corporate read-only; same-repo official endpoints / offline kit и maintenance rehearsal | Нет | Нет | Нет |
| Same-repo PR pilot | Locked | Read-only / bounded pilot | Нет | Нет | Нет |
| Manual ordinary, full_weekly_run=false | Locked | Нет, все VPN jobs skipped | Только terminal marking при apply | Gated | Current UTC saved logical schema 2 (storage schema 3 supported) |
| Manual full, full_weekly_run=true | Live | Full | Plan binding и verified evidence | Rolling-only, DAT должен совпасть | Forced dry-run |
| Manual exact recovery, recovery_transaction=<ID> | Exact journal, без новой сборки | Нет | Только exact CAS при PREPARED | Rolling-only, exact bundle | Нет |
| Recovery + full_weekly_run=true | Ошибка recovery | Нет | Нет | Нет | Нет |

Manual inputs: full_weekly_run, recovery_transaction. Обычный manual может писать production при AUTOPROMOTION_MODE=apply. Full manual не полностью read-only: state может обновиться. Для незавершённой promotion использовать только exact recovery из журнала, не новую сборку; [recovery ограничения](operations.md).

| Job | needs | Guard / права |
| --- | --- | --- |
| recovery | — | main schedule (`journal-release recover-scheduled --auto-complete`) или explicit recovery (`journal-release recover`); exact journal; contents write; 35 min |
| build | recovery | main/PR; schedule только recovery idle; прочие только recovery skipped; Pure Go checks (`go test -race ./...`); read; 30 min |
| publish | build | main non-PR; allowed and not identical; contents write; 15 min |
| post-publish | build,publish | both success; read; 15 min |
| publication-check | build,publish,post-publish | main non-PR; explicit publication disposition; read; 5 min |
| official-endpoints | build | schedule/full или same-repo PR; research only; read; 8 min |
| corporate-audit | build | PR/schedule/full; read; 8 min |
| weekly-review | build | main schedule/full, review_pending; contents/PR write; 5 min |
| weekly-vpn-plan | build,corporate,official-endpoints | research enabled, batches, corporate not failed/cancelled; 7-цикловый обход `1/7` явных RU-правил (`PublishedAuditShards = 7`, `vpnPrescreenShard`, `vpnPrescreenCatchUpDays`, `vpnPrescreenRootCovered`), приоритетные новые/изменённые домены; read; 10 min |
| weekly-vpn-reserve | build,plan | main schedule/full; exact plan binding and durable backlog before VPN; contents write; 5 min |
| weekly-vpn-kit | build | offline toolkit; allowed research or PR kit test; read; 8 min |
| weekly-vpn-measure | build,plan,reserve,kit | targets; successful plan binding on main or skipped reserve on PR; read; 30 min; max-parallel 4; up to 8 shards per run |
| weekly-vpn-collect | build,plan,reserve,measure | targets; verified partial shards only under existing guard; read |
| weekly-vpn-quarantine | build,plan,reserve,kit,measure,collect | main schedule/full; verified complete or allowed partial evidence; `prepare_state` `timeout-minutes: 10`; contents write; 20 min |
| auto-promotion | build,publish,post,publication-check,plan,reserve,kit,measure,collect,quarantine | guard below; режимы через `vars.AUTOPROMOTION_MODE` и `vars.AUTOPARKING_MODE`, 7-состоянийная политика парковок, перенос сверх суточных лимитов до 7 UTC-суток (`auto_promotion_carryover.go`); contents/PR write; 60 min |
| schedule-alert | recovery,build,publish,post,publication-check,corporate,VPN jobs,review,promotion | `geosite-delta schedule-alert-eval --pipeline` (подавляет штатные и самовосстановленные события); schedule/full; issues write; 5 min |

Auto-promotion: !cancelled, main, build и publication-check success; publish/post оба success либо оба skipped при доказанном no-op или явной блокировке gate. Schedule/full требует plan/reserve/kit/collect/quarantine success и measure success либо failure с partial_verified=true; ordinary manual требует все шесть VPN jobs skipped. Режимы `AUTOPROMOTION_MODE` и `AUTOPARKING_MODE` управляются через Repository Variables (`vars.AUTOPROMOTION_MODE`, `vars.AUTOPARKING_MODE`); пустой `vars.AUTOPARKING_MODE` наследует `apply`/`shadow` от `vars.AUTOPROMOTION_MODE`. Empty plan сохраняет backlog, но не запускает measurement/promotion. Locked promotion повторяет strict validation. PR pilot только same repo и разрешённые ветки или label vpn-live-test; не ставить label на документационный PR. PR с изменениями только `docs/**` и `README.md` не запускает build-workflow (docs-only push main также не запускает ordinary publish). Dated rehearsal launcher — исторический. `maintenance-rehearsal` — read-only same-repo PR; `maintenance-dossier`/`maintenance-draft` — schedule-only report lane, `pipeline-metrics` — наблюдение schedule/full. См. [maintenance](p2-2-maintenance.md). Отдельные workflows: [discover-candidates.yml](../.github/workflows/discover-candidates.yml) и [discover-rustore.yml](../.github/workflows/discover-rustore.yml) выполняют автономную очистку/дедупликацию очереди (`import-candidates --prune-only`) и защиту от повторного импорта (`--retired data/retired-domains.json`); [schedule-watchdog.yml](../.github/workflows/schedule-watchdog.yml) использует `schedule-alert-eval --watchdog-incidents` для подавления штатных и самовосстановленных инцидентов.

## Gate

1. Сверить rolling DAT и sidecar; независимо проверить floor v11.5 по SHA pin.
2. Live candidate сохраняется отдельно. Projection допускает старое покрытие и typed approvals, восстанавливает ранее покрытые rules, скрытые pruning, не выдумывает потерянное покрытие. HOLD/reject исключаются. Не-RU проверяется отдельно.
3. Strict release-check: rolling + floor, approvals, exact protected rules, retired/unregistered и review policy. Live codes 3 pending additions, 4 upstream drift — review only; иные ошибки fail. Drift использует независимо одобренный rolling для research baseline, raw live сохраняется.
4. Freshness обязательна для обычной live публикации. Full rehearsal требует DAT equality. No-op identity проверяет весь bundle и delivery, не только DAT. Publish при разрешённом gate и изменившемся bundle.

## Проверка и доставка

DAT + per-category SRS/MRS (18 каждого), pinned compilers sing-box 1.14.9, mihomo v1.19.35; exact round-trip, 74 golden per format. 5 core files + 36 binaries + 2 checksums = 43 GitHub assets. CDN branch DAT + 36 binaries = 37 (`geosite_mrs.sha256sum` публикуется только в GitHub Release), всего 80 артефактов. Sealed manifest, publisher verifies names/hashes/current rolling, changed assets only, delivery verifies downloaded bytes. Retry release offsets 0/15/45/90s, CDN 0/15/45/105/195/315/435/555s, 16 workers, only pending. Не атомарно между каналами; failure требует диагностики. Numbered receipt — 5 core files и replay, derived assets отдельно. [Recovery](release-recovery.md).

[VPN](weekly-vpn-review.md) · [Auto-Promotion](auto-promotion.md) · [Runbook](operations.md) · [Тесты и результаты](audit/stage-3-architecture.md#7-test-coverage-and-observed-production).
