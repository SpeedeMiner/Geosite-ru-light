# Project checkpoints

## Current state / resume from

- PR [#148](https://github.com/SpeedeMiner/Geosite-ru-light/pull/148), Draft. Main at `d8da6c22796e7753ae0d1c77dcda6c53f8b8d47d`. This entry covers the next S10.6 functional group. Source HEAD `0ca98180c6237f3916825d00a87ef9140c9aba66`. The resulting commit and its exact-HEAD CI are recorded in the PR conversation.
- Resume by checking the PR HEAD and the final CI results in that conversation. S10.6 remains open. Remaining work includes the report admission and complete State transition orchestration, then pinned VPN transport and S10 parity/cleanup. Preserve independent evidence validation and the protected publication path.

## F-ID register

| Task | Risk | State | Evidence / next step |
|---|---|---|---|
| S10.6 (plan task ID; no separate F-ID assigned) | R2 | Partial | Native State row/receipt assembly, promotion eligibility, registration scheduling hints, monitor archive and recovery binding. Check exact-HEAD CI and continue the remaining transition orchestration. |
| S10 | R2 | Open | Full pinned-input parity, State/recovery replay and cleanup remain. Live CT acceptance S08.2 remains separate. |

## 2026-12-18 UTC — S10.6 / R2

- Base main `d8da6c22796e7753ae0d1c77dcda6c53f8b8d47d`; verified source HEAD `0ca98180c6237f3916825d00a87ef9140c9aba66`. Its five PR workflows completed successfully. New HEAD CI is pending until verified in the PR.
- Go owns credited row assembly, bounded receipts, scheduling metadata, promotion eligibility, registration hints and terminal monitor/recovery checks. Python retains report admission, network callbacks, storage and independent State validation. No routing policy or IPv4/IPv6 coverage changes.
- Targeted Go tests and vet passed using Go 1.27.4 and the supplied offline cache on Windows. A local validation overlay substituted Linux-only store syscall code for compilation; it was never committed. State, scheduler, parking lifecycle and recovery Python tests passed. 48 synthetic transitions matched the source HEAD. Windows parking transaction tests failed on file inventory; the same failure reproduced on the source HEAD. Linux CI remains required. No production, State, release or main writes.

## Earlier merged PRs

GitHub reports the following merges on 2026-12-15. CI below refers to the merge commit's push workflow, where available. These merges do not close S10.6 or establish publication.

| PR | Merge SHA | Push CI |
|---|---|---|
| [#147](https://github.com/SpeedeMiner/Geosite-ru-light/pull/147) | `b9f0931533081d247d9de0e4824d6174de999290` | SUCCESS |
| [#146](https://github.com/SpeedeMiner/Geosite-ru-light/pull/146) | `0251f97d70903c98dd7d88b9987bdb1dbb46bf95` | SUCCESS |
| [#144](https://github.com/SpeedeMiner/Geosite-ru-light/pull/144) | `b8f14ad8790cae552a4e5108f849a5e56cb5b653` | SUCCESS; one-time rehearsal SKIPPED |
| [#143](https://github.com/SpeedeMiner/Geosite-ru-light/pull/143) | `3df30765b5b1b745431f9a6afecc4eb63f7800ed` | SUCCESS |
| [#142](https://github.com/SpeedeMiner/Geosite-ru-light/pull/142) | `a234f6b50d415491a6134c2110553e91650bfed9` | FAILURE |
| [#141](https://github.com/SpeedeMiner/Geosite-ru-light/pull/141) | `99db9ecfd291ebe98d37b5b7c94e89c67ae0ef48` | [SUCCESS](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/49536825874) |
| [#140](https://github.com/SpeedeMiner/Geosite-ru-light/pull/140) | `192d23b54f1272fd702364a70bf946821f001186` | SUCCESS |
| [#139](https://github.com/SpeedeMiner/Geosite-ru-light/pull/139) | `58066a48450ffb0766fea939209fae61699c97cd` | SUCCESS |
