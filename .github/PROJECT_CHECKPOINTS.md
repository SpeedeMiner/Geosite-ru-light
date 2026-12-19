# Project checkpoints

## Current state / resume from

- PR [#148](https://github.com/SpeedeMiner/Geosite-ru-light/pull/148), Draft. Main `d8da6c22796e7753ae0d1c77dcda6c53f8b8d47d`. Source HEAD `f0108a229c6d9dd1eb804ebeec6914c4f5b7dd7f` passed all five PR workflows. The new commit and exact-HEAD CI are recorded in the PR conversation.
- S10.6 remains partial. Go now applies ordinary observations, parking proof and registration hints together and selects the registration backlog. Python retains registry-backed recovery/archive authority, network callbacks and independent State validation. Continue pinned VPN transport and final parity/cleanup after remaining transition checks. Live CT S08.2 is separate.

## F-ID register

| Task | Risk | State | Evidence / next step |
|---|---|---|---|
| S10.6 (plan task ID; no separate F-ID assigned) | R2 | Partial | Native ordinary observation transitions and registration backlog selection. Verify exact-HEAD CI in the PR; retain registry authority and independent validation. |
| S10 | R2 | Open | Full pinned-input parity, State/recovery replay and cleanup remain. Live CT acceptance S08.2 remains separate. |

## 2026-12-19 UTC — S10.6 / R2

- Base main `d8da6c22796e7753ae0d1c77dcda6c53f8b8d47d`; verified source HEAD `f0108a229c6d9dd1eb804ebeec6914c4f5b7dd7f`. GitHub Actions [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50457088685), [Parking](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50457088631), [Registry](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50457088640), [Source Lock](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50457088629) and [Publication Guard](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50457088636) succeeded. New HEAD CI is recorded in the PR.
- Go combines row assembly, parking proof and registration hints, and selects the protected registration backlog. Removed the replaced assembly and candidate CLI boundaries. Routing and IPv4/IPv6 coverage are unchanged.
- Targeted Go tests and 27 Python State, scheduler, parking and recovery tests passed. Windows compilation used a temporary Linux syscall overlay outside the checkout. No main, State, release or production writes.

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
