# Действующая архитектура CI/CD

Baseline e281cb85; [workflow](../.github/workflows/blank.yml), [техническая сверка](audit/stage-3-architecture.md). Имена weekly-* исторические: cron ежедневно 00:00 UTC, 05:00 UTC+5; задержка GitHub возможна. Общий concurrency group, cancel-in-progress=false; это не гарантия сохранения всех pending runs.

```mermaid
flowchart TD
    B["build: inputs, tests, gate, formats"] --> P["publish if allowed and changed"]
    P --> D["post-publish delivery"]
    B --> D
    B --> C["corporate-audit"]
    B --> R["weekly-review if pending"]
    B --> V["weekly-vpn-plan"]
    C --> V
    V --> M["weekly-vpn-measure"]
    B --> M
    M --> K["weekly-vpn-collect"]
    B --> K
    V --> K
    K --> Q["weekly-vpn-quarantine"]
    B --> Q
    M --> Q
    B --> A["auto-promotion guard"]
    D --> A
    P --> A
    V --> A
    M --> A
    K --> A
    Q --> A
    A --> W["Validated main then state then rolling"]
```

Граф зависимостей основных jobs; фактический запуск каждого job определяется guard ниже. Для читаемости schedule-alert не показан: он зависит от всех основных jobs.

| Mode | Build | Corporate / VPN | State | Publish | Auto-Promotion |
| --- | --- | --- | --- | --- | --- |
| Schedule main | Live projection | Да / full | Да при полном evidence | Rolling-only, fresh/gated | Apply либо dry-run |
| Push main | Locked | Нет | Нет | Gated; numbered условно | Нет |
| PR | Locked | Corporate read-only / нет | Нет | Нет | Нет |
| Same-repo PR pilot | Locked | Read-only / bounded pilot | Нет | Нет | Нет |
| Manual ordinary, full_weekly_run=false | Locked | Нет, все VPN jobs skipped | Только terminal marking при apply | Gated | Current UTC saved schema2 |
| Manual full, full_weekly_run=true | Live | Full | Да | Rolling-only, DAT должен совпасть | Forced dry-run |
| Manual exact recovery, recovery_transaction=<ID> | Exact journal, без новой сборки | Нет | Только exact CAS при PREPARED | Rolling-only, exact bundle | Нет |
| Recovery + full_weekly_run=true | Ошибка recovery | Нет | Нет | Нет | Нет |

Manual inputs: full_weekly_run, recovery_transaction. Обычный manual может писать production при AUTOPROMOTION_MODE=apply. Full manual не полностью read-only: state может обновиться. Для незавершённой promotion использовать только exact recovery из журнала, не новую сборку; [recovery ограничения](operations.md).

| Job | needs | Guard / права |
| --- | --- | --- |
| build | — | main/PR; read contents/actions; 30 min |
| publish | build | main non-PR; allowed and not identical; contents write; 15 min |
| post-publish | build,publish | both success; read; 15 min |
| corporate-audit | build | PR/schedule/full; read; 8 min |
| weekly-review | build | main schedule/full, review_pending; contents/PR write; 5 min |
| weekly-vpn-plan | build,corporate | build success, corporate not failed/cancelled, batches, allowed mode; read; 5 min |
| weekly-vpn-measure | build,plan | targets, allowed event; read; 25 min; max-parallel 4 |
| weekly-vpn-collect | build,plan,measure | targets, allowed event; partial analysis allowed, incomplete fails; read |
| weekly-vpn-quarantine | build,measure,collect | main schedule/full, measure/collect success; contents write; 20 min |
| auto-promotion | build,publish,post,plan,measure,collect,quarantine | guard below; contents/PR write; 60 min |
| schedule-alert | all main jobs | schedule/full failure/cancelled; issues write; 5 min |

Auto-promotion: !cancelled, main, build success; publish/post both success **или оба skipped**. Schedule/full требует всех четырёх VPN jobs success. Ordinary manual требует всех четырёх skipped. Empty plan может skip promotion; skipped publication не обязательно подтверждает delivery, может быть blocked review. Locked promotion повторяет strict validation. PR pilot только same repo и разрешённые ветки или label vpn-live-test; историческая fix/daily-approved-publication есть в build/plan, но не measure/collect без label (T05). Не ставить label на документационный PR. PR docs/** triggers, README alone нет; docs-only push main не запускает ordinary publish. Dated rehearsal launcher — исторический.

## Gate

1. Сверить rolling DAT и sidecar; независимо проверить floor v11.5 по SHA pin.
2. Live candidate сохраняется отдельно. Projection допускает старое покрытие и typed approvals, восстанавливает ранее покрытые rules, скрытые pruning, не выдумывает потерянное покрытие. HOLD/reject исключаются. Не-RU проверяется отдельно.
3. Strict release-check: rolling + floor, approvals, exact protected rules, retired/unregistered и review policy. Live codes 3 pending additions, 4 upstream drift — review only; иные ошибки fail. Drift использует независимо одобренный rolling для research baseline, raw live сохраняется.
4. Freshness обязательна для обычной live публикации. Full rehearsal требует DAT equality. No-op identity проверяет весь bundle и delivery, не только DAT. Publish при разрешённом gate и изменившемся bundle.

## Проверка и доставка

DAT + per-category SRS/MRS (18 каждого), pinned compilers sing-box 1.13.12, mihomo v1.19.27; exact round-trip, 74 golden per format. 5 core files + 36 binaries + 2 checksums = 43 GitHub assets. CDN branch DAT + 36 binaries + MRS checksum = 38. Sealed manifest, publisher verifies names/hashes/current rolling, changed assets only, delivery verifies downloaded bytes. Retry release offsets 0/15/45/90s, CDN 0/15/45/105/195/315/435/555s, 16 workers, only pending. Не атомарно между каналами; failure требует диагностики. Numbered receipt — 5 core files и replay, derived assets отдельно. [Recovery](release-recovery.md).

[VPN](weekly-vpn-review.md) · [Auto-Promotion](auto-promotion.md) · [Runbook](operations.md) · [Тесты и результаты](audit/stage-3-architecture.md#7-test-coverage-and-observed-production).
