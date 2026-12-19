# Project checkpoints

## Current state / resume from

- PR [#148](https://github.com/SpeedeMiner/Geosite-ru-light/pull/148), Draft. Main `d8da6c22796e7753ae0d1c77dcda6c53f8b8d47d`. Source `cbfd2f10eb70b2dae6a09efd3f9db8d1d838cc8f` passed all five PR workflows. S10.9 implementation and its exact-HEAD CI are tracked in the PR.
- S10.6–S10.8 migrate State transitions, VPN scheduling and the pinned tunnel boundary. S10.9 migrates runtime catalog, exit admission and completion decisions. Verify final format/State/recovery parity from the current CI results. Live CT S08.2 remains separate.

## F-ID register

| Task | Risk | State | Evidence / next step |
|---|---|---|---|
| S10.6 (plan task ID) | R2 | Implemented | Native State transition; new HEAD CI recorded in PR. |
| S10.7 (plan task ID) | R2 | Implemented | Native VPN scheduling and budget; new HEAD CI recorded in PR. |
| S10.8 (plan task ID) | R2 | Implemented | Native profile, catalog, firewall and process lifecycle; current CI recorded in PR. |
| S10.9 (plan task ID) | R2 | Implemented | Native runtime catalog selection, diagnostics, route, admission and completion; exact-HEAD CI recorded in PR. |
| S10 | R2 | Open | Final parity and cleanup. Live CT S08.2 remains separate. |

## 2026-12-19 UTC — S10.9 / R2

- Main `d8da6c22796e7753ae0d1c77dcda6c53f8b8d47d`, source HEAD `cbfd2f10eb70b2dae6a09efd3f9db8d1d838cc8f`. Source CI: [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50465712714), [Parking](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50465712609), [Registry](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50465712603), [Source Lock](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50465712608), [Publication Guard](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50465712683) all SUCCESS. Publication and recovery jobs skipped. New HEAD requires its own CI result in the PR.
- Go selects deduplicated catalog identities, classifies bounded OpenVPN diagnostics, checks the route, and decides exit admission and complete negative evidence. Python retains pinned network callbacks, independent public-IP checks and canary lifecycle. Local targeted Go tests/vet and 250 exact-parent catalog/diagnostic/completion comparisons passed. The pinned historical State round-trip preserved logical and promotion digests for 215 domains. Linux build and test compilation passed.
- Windows uses a temporary syscall overlay. Expanded local tests exposed unsupported Linux toolkit/symlink/Git operations and three parking calibration failures also present with the baseline binary. Full Linux execution and compiler-byte parity remain subject to the standard CI. IPv4/IPv6 routing and domain coverage are unchanged. No main, State, release or production writes. Next verify exact-HEAD CI and its build, golden and CAS results before accepting S10.

## 2026-12-19 UTC — S10.8 / R2

- Main `d8da6c22796e7753ae0d1c77dcda6c53f8b8d47d`; base PR HEAD `6b3bf1f0cb6120199aba3b76b4eb4133c42aca79` passed [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50463230424), [Parking](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50463230415), [Registry](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50463230395), [Source Lock](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50463230732) and [Publication Guard](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50463230373). Publication and recovery jobs skipped.
- Go handles VPN catalog/profile parsing, safe config rendering, firewall snapshot/restore and OpenVPN supervision. Python retains pinned-source and namespace checks, metadata callbacks and two-exit canary admission. Local targeted Go tests and vet, Python tunnel tests and 500 profile/config plus 229 catalog comparisons passed with a Windows syscall overlay. Full Windows VPN suite has pre-existing platform and baseline failures. New exact-HEAD CI is recorded in the PR.
- IPv4/IPv6 routing and domain coverage unchanged. No main, State, release or production writes. Next is S10 parity and cleanup.

## 2026-12-19 UTC — S10.6 / S10.7 / R2

- Base main `d8da6c22796e7753ae0d1c77dcda6c53f8b8d47d`; source `8c3c0c190533fde385a227c9defdb92f8f36747e` passed [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50461129313), [Parking](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50461129289), [Registry](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50461129296), [Source Lock](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50461129335) and [Publication Guard](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50461129301). Final CI for this change is recorded in the PR.
- Native State transition binds observation authority to admitted rows. VPN selection and attempt accounting use Go; network callbacks and independent validation remain. Targeted Go tests and vet passed with a temporary Windows overlay; 12 VPN budget tests, 250 synthetic pool/budget cases and 90 daily State transitions matched the source. IPv4/IPv6 routing and coverage unchanged. No production, main, State or release writes.

## 2026-12-19 UTC — S10.6 / R2

- Base main `d8da6c22796e7753ae0d1c77dcda6c53f8b8d47d`; verified source HEAD `dd1c04e1eb88c26d832e1c0deb66a95786655490`. [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50459091099), [Parking](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50459091080), [Registry](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50459091119), [Source Lock](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50459091079) and [Publication Guard](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50459091293) succeeded. New HEAD CI is recorded in the PR.
- Go combines admission and registry-bound recovery/archive decisions and selects the credited public-IP window. Targeted Go tests and vet, 60 Python tests and 60/60 synthetic transition comparisons passed. Windows compilation used a temporary Linux syscall overlay. The Windows parking transaction inventory failure and unsupported VPN toolkit platform also reproduce at the source HEAD.
- Related VPN evidence group: native uTLS classification and producer envelope assembly; Python retains the network callback and ASCII JSONL framing. Producer-field parity and mismatched-host rejection tests passed. Pinned external transport remains unchanged.
- Routing and IPv4/IPv6 coverage are unchanged. No main, State, release or production writes.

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
