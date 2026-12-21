# Project checkpoints

## Current state / resume from

- 2026-12-21 UTC, passive candidate discovery and JSONL intake, F-ID unassigned, R1. Base main `416787237875d751affb2d24c0fc83233956ff70`. Candidate validation covers the working tree; record the exact PR HEAD and CI in the PR description after checks.
- Added opt-in passive probe fields and audit TSV intake, DNS signal scoring and verified ASN prioritization. Commands `passive-probe`, `import-candidates` and `score-candidates` cannot write routing rules or DAT. Passive collection adds no network operations. DNS scoring is explicit.
- Windows uTLS race/vet and delta focused race/vet PASS. Full delta race FAIL on Windows due to platform and fixture limitations. Linux test compilation PASS; Linux execution remains open. Protected store locking retains Linux semantics and fails closed elsewhere.
- IPv4/IPv6 routing and published coverage unchanged. Next verify exact-HEAD Linux CI and review audit output. No publication or workflow dispatch performed. See [usage](../docs/passive-candidate-discovery.md).
- GitHub API confirms [PR #167](https://github.com/SpeedeMiner/Geosite-ru-light/pull/167) merged as `416787237875d751affb2d24c0fc83233956ff70` from verified HEAD `7b20f20b02a585d1b26a61b529d5ed35c55b2f02`. [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50882426131) SUCCESS; publication, VPN measurement and auto-promotion SKIPPED. Merge used skip CI, no push run observed. Published coverage unchanged by that patch; live paired measurements and publication remain unverified.

## Previous state / resume from

- 2026-12-21 UTC, endpoint audit and subdomain proposals, F-ID unassigned, R2. GitHub main `0966443f33c5a13bdf34df8c9d65678f768b7895`; local HEAD `f1540ba0a595772520340b12dc969873ad11a7d5` has pre-existing unrelated changes. This patch is uncommitted. Tests cover the working tree, with no new candidate SHA or CI.
- Added separate TLS/SAN and HTTP/WAF probe fields and a read-only paired RU/runner audit. Specialized API responses can yield RU_ONLY when the runner has a transport failure or explicit block. Verified local ASN country data can strengthen the finding. Five existing full rules and a separately confirmed RU_ONLY apex can produce a proposal, subject to shared-host and public-suffix exclusions. No rules are rewritten.
- uTLS Windows race and vet PASS. Focused delta race and vet PASS with a temporary Windows syscall overlay that disables file locking and no-follow flags. Synthetic CLI proposal smoke test PASS. Native root race and vet FAIL on Linux-only syscalls and pre-existing untracked validation directories. Python classification/observation/contract suite on the isolated main-based branch: 42 tests, 3 calibration failures, reproduced with the classifier change removed. Linux full-suite acceptance remains pending.
- IPv4/IPv6 routing and published coverage unchanged. No live paired measurements or publication verified. Next review the PR's exact-HEAD CI and paired audit evidence before considering proposals. Record final CI and HEAD in the PR description.
- GitHub reconciliation confirmed [PR #166](https://github.com/SpeedeMiner/Geosite-ru-light/pull/166) merged as `0966443f33c5a13bdf34df8c9d65678f768b7895` from source `8fcecbc4bd2a89f905a257c06d763e61600cd789`. Source [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50877244126) and [Publication Guard](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50877244066) succeeded. Merge used skip CI; no push run observed. Publication and coverage remain unverified.

## Previous state / resume from

- 2026-12-21 UTC, DNS screening and shard canary, F-ID unassigned, R2. Main base `d8d6124b7642484a6fc5447d4d389577371f7664`; local checked HEAD `f1540ba0a595772520340b12dc969873ad11a7d5` contains unrelated changes. Tests cover the uncommitted working tree. No new source SHA or CI exists for this patch.
- Bogon-only answers stop before dialing. SERVFAIL receives one CD diagnostic per failed lookup, with diagnostic IPs kept separate. Global runner screening excludes only two-resolver confirmed NXDOMAIN with negative NS/SOA checks or confirmed bogon answers. Inconclusive checks retain targets. A shard checks RU HTTPS, global HTTPS and DoH before its existing admission canary.
- Windows uTLS race and vet PASS, 27 Python tests PASS with a temporary Windows syscall overlay, focused geosite-delta race and vet PASS with that overlay. Native geosite-delta race and vet FAIL on Linux-only syscalls. Namespace script LF check PASS. The overlay disables file locking and no-follow flags for local tests only.
- IPv4/IPv6 routing and published coverage unchanged. No live VPN measurement, publication, commit, push, PR or dispatch. Next verify on Linux CI and an authorized VPN cycle. Synchronize this working-tree checkpoint when a PR is permitted.

### GitHub reconciliation

GitHub API confirms merged PRs #159–#164. Source Build succeeded for each. Publication and coverage remain unverified.

| PR | Source HEAD | Merge SHA | Build |
|---|---|---|---|
| [#159](https://github.com/SpeedeMiner/Geosite-ru-light/pull/159) | `cff04994c6e73dddb1abbe9bdb622099d0c73328` | `2a9a167f8d10570e84dccc4fefd24eb9fa135aeb` | [SUCCESS](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50588659395) |
| [#160](https://github.com/SpeedeMiner/Geosite-ru-light/pull/160) | `f90b1dd6305cb2f6ee1e50eb6a91191a393a4241` | `6c5fb16f84093c60a0f78d1d7fed13a0a4fce221` | [SUCCESS](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50602337396) |
| [#161](https://github.com/SpeedeMiner/Geosite-ru-light/pull/161) | `914741014905e0f004604a0dcbc030bdb56e1ed5` | `a4042ff4a61387dbe53164bad9941b7c91cf50a7` | [SUCCESS](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50615663109) |
| [#162](https://github.com/SpeedeMiner/Geosite-ru-light/pull/162) | `ca24f5872b1e65e6bbe4b5bae38672ad6348056a` | `f6df6a759c642546178c727e90986487730a52b1` | [SUCCESS](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50641887943) |
| [#163](https://github.com/SpeedeMiner/Geosite-ru-light/pull/163) | `1cf5a8d67a0c288ad247c1c4dce77bb1495be7bf` | `6f9da931b9721bacec0fc77b92835beffaa3fab9` | [SUCCESS](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50645430990) |
| [#164](https://github.com/SpeedeMiner/Geosite-ru-light/pull/164) | `0d3d44b380ba4356abee45f27808f9cecbac6495` | `da6b4b6bceceb5d06680659873c7e844a741a3cc` | [SUCCESS](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50648122655) |
| [#165](https://github.com/SpeedeMiner/Geosite-ru-light/pull/165) | `471184bedcdbef2d2d91704cca738b06708577b5` | `d8d6124b7642484a6fc5447d4d389577371f7664` | [SUCCESS](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50868383766) |

Main [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50871522485) succeeded at `d8d6124b7642484a6fc5447d4d389577371f7664`. Publication and coverage remain unverified. Historical checkpoints follow.

## Previous state / resume from


- 2026-12-20 UTC, single downloaded VPN shard, F-ID unassigned, R2. Base and verified incident HEAD `6f9da931b9721bacec0fc77b92835beffaa3fab9`; fix is uncommitted, exact candidate HEAD and CI pending. [Run 50646231503](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50646231503) failed collection: download-artifact v7 flattened the sole matched shard into the results root. Two valid exits existed, but four integrity errors followed from the missing expected shard directory; quarantine and promotion were skipped.
- Attribute a flattened shard only when its content-addressed exit receipts agree on an in-range batch index. Existing plan, receipt, observation, ASN and strict completeness checks remain mandatory; missing or ambiguous attribution fails closed. Replay of the actual plan and shard: 1/1 complete, zero integrity errors, AS8752 and AS35032; host verdict UNKNOWN due to TCP timeouts. IPv4/IPv6 routing and coverage unchanged. Next run candidate Linux CI and verify a subsequent authorized live cycle; no production publication verified.
- Windows local evidence-contract suite passed 21 tests with a native executable built from this base using a temporary syscall overlay. The combined 23-test run had one unrelated Windows planner fixture failure (`expected exactly one RU additions section`); Linux CI is pending. No live workflow was dispatched.
- [PR #163](https://github.com/SpeedeMiner/Geosite-ru-light/pull/163) source `1cf5a8d67a0c288ad247c1c4dce77bb1495be7bf`, merged `6f9da931b9721bacec0fc77b92835beffaa3fab9`; source [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50645430990) and [Registry](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50645430823) PASS. Merge does not establish successful promotion or publication; the subsequent run failed at VPN collection as above.

- 2026-12-20 UTC, promotion receipt canonical JSON, F-ID unassigned, R2. Base main `f6df6a759c642546178c727e90986487730a52b1`; candidate HEAD and exact CI recorded in this PR. [Run 50643309067](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50643309067) failed in auto-promotion preparation with `noncanonical state JSON` after six VPN shards and quarantine succeeded. Promotion wrote indented receipt JSON while native preparation required compact canonical bytes; existing three main receipts also use indentation.
- Write new promotion receipts in canonical format and read historical indented receipts and State by removing only JSON whitespace before strict canonical token/order validation. Decode schema 3 State envelopes before checking logical State. Receipt hashes still bind original bytes; transaction descriptor parsing remains strict. No production refs changed by this fix. At investigation main was `f6df6a759c642546178c727e90986487730a52b1`, State `06bb4a1d8307ecb8240bb19edd38193ce664f047`, no active promotion ref; run artifact reports local target `3ac0a5a100ecb9c6b66777e40a994b2d016e0201`, with no transaction ID or journal commit. Publication and recovery are not confirmed by this review. IPv4/IPv6 policy unchanged, coverage effect unmeasured.
- Focused receipt writer test and native receipt test including all three historical receipts PASS; native decode of the actual run's indented schema 3 State PASS with a temporary test; Linux Go test compilation PASS before the State follow-up. Broader Windows Python run had 4 environment-related errors (Git fixture access and Windows native Go build); exact-HEAD Linux CI and full promotion transaction remain pending. Next review CI and authorize a fresh live cycle separately.
- [PR #162](https://github.com/SpeedeMiner/Geosite-ru-light/pull/162) source `ca24f5872b1e65e6bbe4b5bae38672ad6348056a` passed [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50641887943), [Registry](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50641887853) and [Publication Guard](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50641887868); merged as `f6df6a759c642546178c727e90986487730a52b1` with skip CI. Run 50643309067 subsequently completed all six VPN shards and quarantine; promotion failed as described above.

- 2026-12-20 UTC, VPN partial reports and reliability, F-ID unassigned, R2. Base main `a4042ff4a61387dbe53164bad9941b7c91cf50a7`. Candidate HEAD and exact CI will be recorded in the PR. [Run 1005](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50638915824) failed after one of two VPN shards lacked healthy exits; 17/34 targets were complete. State preparation rejected the partial report because the Python projection omitted the required `status`.
- Pass `status` to native validation; allow a six-shard balanced effective plan when targets permit while retaining validation of old partitions; run up to six shards in parallel, allow 16 pre-admission failures and extend the transport budget to 720 seconds. Exit identity, canaries and complete-evidence gates remain required. IPv4/IPv6 routing policy is unchanged; any coverage change is unmeasured.
- Local validation: 61 focused Python tests PASS, targeted Go VPN tests PASS with a temporary Windows syscall overlay, Linux cross-build PASS. Actual run 1005 report passes native identity validation; State persistence and live VPN performance have not been exercised. Next review exact-HEAD Linux CI and observe an authorized live cycle; CI is not live acceptance.
- [PR #161](https://github.com/SpeedeMiner/Geosite-ru-light/pull/161), Shodan audit discovery, source `914741014905e0f004604a0dcbc030bdb56e1ed5`, merge `a4042ff4a61387dbe53164bad9941b7c91cf50a7`; source [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50615663109) PASS, VPN and publication SKIPPED. [Main Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50616484268) PASS. Run 1005 corporate collection was partial with CT timeouts; Shodan made 12 requests without errors or admitted candidates.

- 2026-12-20 UTC, Shodan InternetDB discovery, F-ID unassigned, R2. Base and checked repository HEAD `6c5fb16f84093c60a0f78d1d7fed13a0a4fce221`; candidate is uncommitted in the isolated checkout. No candidate CI yet.
- Added bounded audit-only reverse-IP discovery for observed unique CORE IPv4, forward DNS verification, breaker and cursor, graph/intake bridge and telemetry. No production routing or IPv4/IPv6 coverage changes measured or applied.
- Python requested suite 35/35 PASS. Focused Go Shodan race tests PASS with temporary Windows syscall overlay; Linux test compilation PASS. Exact unmodified Windows race command fails on Linux-only syscalls. Full overlay race suite fails on Windows filesystem/Git/platform fixtures. Linux CI remains required. Next verify the exact candidate HEAD in Linux CI.
- GitHub API confirms [#160](https://github.com/SpeedeMiner/Geosite-ru-light/pull/160) merged as `6c5fb16f84093c60a0f78d1d7fed13a0a4fce221`; source `f90b1dd6305cb2f6ee1e50eb6a91191a393a4241` [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50602337396) PASS. Push CI was skipped. [#159](https://github.com/SpeedeMiner/Geosite-ru-light/pull/159) merged as `2a9a167f8d10570e84dccc4fefd24eb9fa135aeb`; source `cff04994c6e73dddb1abbe9bdb622099d0c73328` [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50588659395), [Publication Guard](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50588659334) and [Registry](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50588659355) PASS. Push CI skipped. Publication unverified.

## Previous checkpoint / resume context

- 2026-12-20 UTC, daily VPN admission cadence and diagnostic backlog retirement, F-ID unassigned, R2. Base main `2a9a167f8d10570e84dccc4fefd24eb9fa135aeb`; candidate changes are isolated in `fix/weekly-vpn-admission-20h` and will be tracked by the PR.
- Pass the manifest's `planned_at` into native admission and suppress an already credited cross-cycle target only while its last check is less than 20 hours old. Retire only credited, reasonless diagnostics without `ru_asn_ip`; preserve reason-bearing, uncredited and core-evidence queue entries. Credit/state lifecycle, promotion, workflows, scheduler caps, routing and coverage are unchanged. Exact candidate HEAD `df465ebd40b348d4774c00741ce9374eeefd9e0d` passed PR Build run [50598839596](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50598839596): `run-py-tests` 69 files/479 tests, `go test ./...` (including `tools/geosite-delta`), DAT semantic audit, routing assertions, sing-box/mihomo round-trip and read-only CAS/recovery rehearsal. The requested focused `go test -race ./tools/geosite-delta -run TestVPNEffectiveAdmission` was not run: local Go is 1.23.2 while `go.mod` requires 1.26.10, and auto-toolchain download was blocked by DNS; standard PR Build does not use `-race`. No manual workflow dispatch, live VPN measurement, or publication.

- 2026-12-20 UTC, manual daily promotion, F-ID unassigned, R2. Base main `d5136fab037022f3027d7260ba3891fd23b1b4b2`; previous PR source `f0540ff34790fac977a630f1fa252a3ee5ed19a4` passed [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50587639864) for the VPN budget change. The updated HEAD requires its own CI.
- Removed the forced `--dry-run` for manual full daily cycles and permitted trusted main dispatch to apply when repository mode is `apply` and evidence is ready. Manual apply requires current daily State. Parking validation, ref, transaction and semantic gates remain in place. No workflow or production publication initiated manually.
- 18 focused Python workflow/promotion tests passed locally. IPv4/IPv6 routing and coverage unchanged. Next verify exact-HEAD Linux CI.

- 2026-12-20 UTC, weekly VPN pre-admission budget, F-ID unassigned, R2. Base `d5136fab037022f3027d7260ba3891fd23b1b4b2`. Candidate HEAD and CI are recorded in this PR.
- [Run 50575292726](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50575292726) failed a weekly VPN measurement shard after pre-admission failures consumed the real-attempt budget. Track these failures separately with a cap of eight. Preserve six real attempts, two verified healthy RU ASNs, canaries and deadlines.
- On the exact base plus patch, Python budget tests passed 14/14 and the focused Go budget race test passed using a temporary Windows syscall overlay. Native Windows compilation fails on Linux-only syscalls; the full race suite with the overlay has platform-dependent failures. Full Linux CI and live VPN verification remain pending. IPv4/IPv6 routing and coverage unchanged. Next verify exact-HEAD CI and a later authorized live measurement.

- 2026-12-19 UTC, VPN firewall snapshot and cleanup, F-ID unassigned, R2. Base main `d01fbe6f92860b83422931b7dc2ef3d3586fcd18`. Candidate source HEAD and CI are recorded in the PR.
- [Run 989](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50499522904) failed all six measurement shards at `firewall-enter`. Collector failed with no complete shards; quarantine and auto-promotion skipped. Publish and post-publish skipped.
- Initialize a missing filter table by listing it, then require a snapshot containing that table before applying rules. Added bounded native error diagnostics, moved veth deletion before namespace deletion, and return report ownership before upload after the observed EACCES. The native error was suppressed in run 989, so the snapshot hypothesis needs a live check.
- Four isolated Go firewall tests, seven Python tunnel tests, Bash syntax and Linux cross-compilation passed locally. Full Linux execution and live VPN verification remain pending. IPv4/IPv6 policy and coverage unchanged.
- [PR #155](https://github.com/SpeedeMiner/Geosite-ru-light/pull/155) source `82d0a9341d353bc69ea9e9ff8d1ae7be0393e643` passed [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50498753315) and [publication guard](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50498753233). Merged as `d01fbe6f92860b83422931b7dc2ef3d3586fcd18` with skip CI. No push run observed.

## 2026-12-20 UTC — Main reconciliation / R2

| PR | Source HEAD | Merge SHA | Source Build |
|---|---|---|---|
| [#156](https://github.com/SpeedeMiner/Geosite-ru-light/pull/156) | `2568db0f7ab821c9032d831b79c591328eebb6ee` | `77c8d78040b0e9215eaff92d2588876aeeddbb37` | [SUCCESS](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50501262250) |
| [#157](https://github.com/SpeedeMiner/Geosite-ru-light/pull/157) | `d55b4b6310541cbe896b6978d197a27f11e4e2fc` | `35c0638142de457b2d42b32c45633c28362c468c` | [SUCCESS](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50505329278) |
| [#158](https://github.com/SpeedeMiner/Geosite-ru-light/pull/158) | `6df477c6d20ab7c22fb8569ce192321cbd55c485` | `d5136fab037022f3027d7260ba3891fd23b1b4b2` | [SUCCESS](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50508656177) |

Source publication guard also succeeded for each. Publication and coverage gains remain unverified.

## Previous state / resume from

- 2026-12-19 UTC, Go cache and VPN namespace run identity, F-ID unassigned, R2. Base `81ef37a193af4e0b3e6844cc1b5c04d17d5d35ad`. Source candidate contains cache restoration before the promotion guard and positive 1–18 digit run IDs. Exact source HEAD and CI are recorded in the PR.
- [Run 987](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50496854863) had six failed VPN measurement shards, collector failed, quarantine and auto-promotion skipped. Build and corporate audit succeeded; cache extraction reported existing module files. Publish and post-publish jobs succeeded. No new publication initiated by this fix.
- Focused static tests and Bash syntax passed locally. Bash smoke checks with stubs passed for the 11-digit ID and invalid boundaries. Full Windows unittest failed because the root-only Linux harness cannot use its shell stubs on Windows. Verify on Linux CI and inspect a subsequent live cache restore and VPN run. IPv4/IPv6 coverage and policy unchanged.

## 2026-12-19 UTC — Main reconciliation / R2

| PR | Source HEAD | Merge SHA | Push Build |
|---|---|---|---|
| [#149](https://github.com/SpeedeMiner/Geosite-ru-light/pull/149) | `3e64a8a6ee21da01a8b583407daac57b98c0a601` | `9daadc7ec91aaecb842cce644288683404214e3c` | [SUCCESS](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50484102268) |
| [#150](https://github.com/SpeedeMiner/Geosite-ru-light/pull/150) | `fc1e75505a9828c02856b3f6e1d569b3f9a05a7e` | `8b361e3d13b924ead02f160e5bc7b54eeee83aac` | [SUCCESS](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50486049953) |
| [#151](https://github.com/SpeedeMiner/Geosite-ru-light/pull/151) | `f1540ba0a595772520340b12dc969873ad11a7d5` | `2f8411518d8896d9ca78df46c58ca596b1b4ce70` | [SUCCESS](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50488872241) |
| [#152](https://github.com/SpeedeMiner/Geosite-ru-light/pull/152) | `48bd7b2c0196cbc765ceaeeafaa92e846c57c5c2` | `2d1b1cd74c26e35605013ecc148915b8dc63a65d` | [SUCCESS](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50492007426) |
| [#153](https://github.com/SpeedeMiner/Geosite-ru-light/pull/153) | `78e24c43f2e54d5a0a93bf497ebfcee1c0a19329` | `4f50f11bf8bdcc10c0ded5ae7c58912cba1f0952` | [SUCCESS](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50494620957) |
| [#154](https://github.com/SpeedeMiner/Geosite-ru-light/pull/154) | `71b62b49c8e3e10ac472ae3563535dcc73366a61` | `81ef37a193af4e0b3e6844cc1b5c04d17d5d35ad` | [SUCCESS](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50496272555) |

- Merges and push Build confirmed via GitHub API. Publication and coverage gains for these merges were not independently verified. S08.2 and S10 remain open.

## Previous state / resume from

- Main `c645220b7a5bf9b79de592561cb4e95693e501a0`. [PR #148](https://github.com/SpeedeMiner/Geosite-ru-light/pull/148) merged. S10.12 source `44f76509ce67280824a74e46f13b4087519925ea` passed 5/5 PR workflows. Main Build passed.
- [PR #149](https://github.com/SpeedeMiner/Geosite-ru-light/pull/149) contains the seven Go fixes. Corrected the integration test expectations after the first Build failed. Verify CI on the updated head before integration. S08.2 remains open for its main-only trusted cursor gate.

## F-ID register

| Task | Risk | State | Evidence / next step |
|---|---|---|---|
| Passive candidate discovery (F-ID unassigned) | R1 | Local candidate | Windows uTLS race/vet and delta focused race/vet PASS. Full delta Windows race FAIL; verify on Linux. Audit-only, coverage unchanged. |
| DNS screening and shard canary (F-ID unassigned) | R2 | Local candidate | Windows tests passed with the limitations above. Linux CI and live VPN verification remain open. |
| Shodan discovery (F-ID unassigned) | R2 | Local candidate | Focused overlay race and Python integration PASS; verify exact HEAD on Linux. |
| S08.2 live CT | R2 | Open | Two isolated live cycles partially succeeded; verify trusted restore and advancing cursor on main. |
| S10.9 (plan task ID) | R2 | Accepted | Exact HEAD 5fa420c passed 5/5 PR workflows. |
| S10.10 (plan task ID) | R2 | Accepted | Exact HEAD ebad081 passed 5/5 PR workflows. |
| S10.11 (plan task ID) | R2 | Accepted | Exact HEAD d3774f0 passed 5/5 PR workflows. |
| S10.12 (plan task ID) | R2 | Accepted | Source 44f7650 passed 5/5 PR workflows; merged as c645220. |
| S10 | R2 | Open | Final parity, remaining authority and Git/CAS orchestration, pinned callback cleanup. |

## 2026-12-19 UTC — S10.12 / R2

- Main `d8da6c22796e7753ae0d1c77dcda6c53f8b8d47d`; source HEAD `d3774f03006a6c8575a12aaae5b58bb41c1ee093` passed [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50476552056), [Parking](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50476552070), [Registry](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50476552054), [Source Lock](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50476552154), [Publication Guard](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50476552105). Publication and trusted restore/preserve were skipped.
- Go owns State snapshot/ref checks, reservation parent verification, guarded State commit/push and isolated promotion target commit. Independent logical State and receipt validation remain in Python. Targeted Go tests/vet, Linux test compilation/vet, and Python persistence, codec and VPN budget tests passed. Windows Go tests used a temporary syscall overlay. Exact new HEAD CI is recorded in the PR.
- IPv4/IPv6 routing and coverage unchanged. No main, State, release or production writes. Next verify S10 final parity and cleanup. S08.2 live acceptance remains open.

## 2026-12-19 UTC — S10.11 / R2

- Base main `d8da6c22796e7753ae0d1c77dcda6c53f8b8d47d`, source HEAD `60132dfe055b053b2e5ed5c5f0e0d62ff99275c0` verified 5/5 PR workflows. Main matches the preceding checkpoint; no subsequent merged PR was observed. New code requires its own CI.
- Go owns VPN plan binding and legacy ledger validation, research/reservation State patches, and persistence identity and receipt checks. Python retains independent logical State validation and guarded Git/file I/O. Targeted Go tests/vet, Linux test compilation/vet, Python State/binding/codec/persistence tests and 214 source comparisons passed. Windows Go tests used a temporary syscall overlay; Linux execution remains for CI.
- IPv4/IPv6 routing and coverage unchanged. No main, State, release or production writes. Final commit SHA and CI are recorded in the PR comment. Next finish S10 parity/cleanup and retain the separate S08.2 main-only gate.

## 2026-12-19 UTC — S08.2 live CT / R2

- Base d8da6c22796e7753ae0d1c77dcda6c53f8b8d47d; verified source ebad081fbd5d7a434ee036c354797ed4b65078d9. [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50472399264), [Parking](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50472399556), [Registry](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50472399252), [Source Lock](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50472399254), [Publication Guard](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50472399245) SUCCESS. Build corporate-audit succeeded, restore/preserve SKIPPED.
- Go CT transport and scheduler unchanged. Two isolated live cycles retained 1cfresh.com 29591866264 without advance and added ozon.ru 29841674931 in cycle 2. Timeouts and HTTP 502 retained prior cursors. Full Windows race suite failed without Linux syscall support; overlay run failed Git/platform fixtures. Targeted CT race PASS with temporary Windows overlay; Python CT 8 and corporate 13 tests PASS.
- Additional live diagnostic on unchanged Go CT code: two cycles each returned three HTTP 502 responses (150-byte advertised length, zero body bytes read), breaker opened and no cursor was committed. [Raw HTTP and state evidence](https://github.com/SpeedeMiner/Geosite-ru-light/pull/148#issuecomment-7865126875). The test-only recording harness passed; acceptance remains open. [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50473481567) and four other PR workflows succeeded for d9521c474a5f5a76e616ed80d5cc30112ff2224c.
- IPv4/IPv6 routing and coverage unchanged. Next verify the main-only trusted cursor gate. No production writes.

## 2026-12-19 UTC - S10.10 / S08.2 / R2

- Main d8da6c22796e7753ae0d1c77dcda6c53f8b8d47d, source HEAD 5fa420c1b8bbf5e37a56a2b45bf8a609aa37b782. Source CI [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50470521889), [Parking](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50470521847), [Registry](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50470521839), [Source Lock](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50470521946), [Publication Guard](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50470521848) all SUCCESS. Build confirmed 222 golden assertions and read-only CAS 37/37. Publication, recovery and live VPN measurement SKIPPED.
- Go reconciles VPN shard exit identities, receipts, duplicate observations and complete/incomplete pairs. Python retains independent per-record evidence validation. Targeted Go tests/vet and 20 Python contract/aggregation tests passed with a temporary Windows syscall overlay. Linux build and test compilation passed. Full Windows Go suite failed on platform-specific symlink, syscall and Git fixtures; one legacy Python planner test also failed on Windows line endings. New exact-HEAD CI remains required.
- Two bounded live CT cycles retained local cursors for successful responses; ozon.ru timed out in both. Trusted production State restoration remains unverified. IPv4/IPv6 routing and domain coverage unchanged. No main, State, release or production writes.

## Previous checkpoint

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

## 2026-12-19 UTC — Go audit fixes / R2

- F-ID not assigned. Base and checked repository HEAD `c645220b7a5bf9b79de592561cb4e95693e501a0`; fixes remain uncommitted. [PR #148](https://github.com/SpeedeMiner/Geosite-ru-light/pull/148) merged at this base. Source `44f76509ce67280824a74e46f13b4087519925ea` passed [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50478661284), [Parking](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50478661255), [Registry](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50478661261), [Source Lock](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50478661379), [Publication Guard](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50478661279). [Main Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50479691374) succeeded.
- Fixed receipt count types, compact-root normalization, WHOIS retry, ASN denylist normalization, distinct ASN validation, reviewed-addition exit codes and redirect Location validation. Added focused tests. IPv4/IPv6 routing and coverage unchanged.
- Native Windows vet/tests cannot compile Linux syscall references. Linux cross-target vet and test builds passed for both modules. Focused Windows race tests and vet passed with a temporary syscall overlay; full Windows overlay suite failed on platform/Git fixtures. uTLS focused tests passed with a temporary Windows socket overlay. No new CI or publication. Next run full Linux tests on the changes.
## 2026-12-19 UTC — PR #149 CI correction / R2

- F-ID not assigned. Base `c645220b7a5bf9b79de592561cb4e95693e501a0`; verified failing HEAD `18d897aa1767d64371362a0321ecbb7741e481ff`. [Build](https://github.com/SpeedeMiner/Geosite-ru-light/actions/runs/50482823379) failed in TestParkingJournalFaultRetireAndRestoreWithAtomicFailureAndDeliveryRetry because the test expected int counters. Updated both assertions to json.Number.
- Linux cross-target vet and test compilation passed. Updated HEAD requires its own CI. IPv4/IPv6 coverage unchanged. Next verify Build and remaining PR workflows. No merge or publication.
