# Reproduce the GeoSite DAT from reviewed inputs

The build has two modes.

- Pull requests, main pushes and ordinary manual builds use
  `data/geosite-inputs.lock.json`. The file fixes the v2fly checkout and
  all 9 active input files by revision, exact size and SHA-256. For GitHub release
  assets the record also carries the release tag, asset ID and upstream
  digest observed at review. The release URL is not a trust anchor: the
  expected bytes are checked after download. A mismatch is a hard failure.
- Daily scheduled runs (01:17 UTC / 06:17 UTC+5, after idle recovery) and full manual rehearsals (`full_weekly_run=true`, historical input name; promotion forced dry-run) build from live sources and compare their hashes
  and the v2fly revision against the lock. With all sources freshly fetched
  and the semantic gate and DAT/SRS/MRS checks passing, an approved projection may update the
  `latest-optimized` rolling release and the CDN `release` branch. Full manual rehearsal additionally requires the DAT to match the published baseline.
  Identical assets are not uploaded again. A cached Tier-2 fallback is
  usable only for diagnostics and review, never for scheduled publication.
  Unapproved RU additions can open or update the existing review draft
  without changing public artifacts. The schedule does not change the lock
  or create or modify numbered releases. A later separately validated Auto-Promotion may update local rules and rolling, but not the source lock. Reviewed source changes can still
  be pinned in a PR, with routing approvals when needed.

Historical v11.6 example: the initial lock was verified against the exact inputs used to build v11.6.
It does not change any rules, release tags or numbered assets. The JSON
input manifest is included in CI artifacts for inspection. A stale or
unavailable pinned URL fails closed; the lock itself does not archive bytes.

Historical 8 December 2026 baseline: rolling 4543 RU, SHA-256 `ba098e91e33193ebb248a195f1fea7362662e45ad6ae8d3ac716fddc8e98b108`. For historical examples below, use the corresponding reviewed checkout and lock (v11.6); do not expect v11.6 bytes from current main. DigneZzZ is not an active input. See [current architecture](architecture.md) and [operations](operations.md).

## Offline replay

Prepare the repository checkout, the Go version in `go.mod` and its
populated module cache. Prepare a verified reviewed-input archive for the selected checkout and lock (historical locks can differ), as described below. Restore the archive and its v2fly tree before materializing inputs.

Then from the GeoSite repository root:

```sh
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local
go build -mod=readonly -o /tmp/geosite-delta ./tools/geosite-delta
/tmp/geosite-delta reviewed-tree restore-archive /backup/reviewed-inputs.zip /tmp/reviewed-inputs < data/geosite-inputs.lock.json
cp -R /tmp/reviewed-inputs/domain-list-community ./domain-list-community
/tmp/geosite-delta reviewed-tree materialize-archive /tmp/reviewed-inputs
go build -o /tmp/ru-geosite-filter ./tools/ru-geosite-filter
bash tools/build_geosite_dat.sh /tmp/ru-geosite-filter
sha256sum geosite_RU.dat
```

This verifies the restored snapshot and v2fly tree fingerprint, then stages and installs the locked inputs. `geosite-delta locked-materialize` is a lower-level command that accepts validated configuration JSON on stdin; use `reviewed-tree materialize-archive` for this replay. For the historical v11.6 checkout (not current main), the final DAT is
83,092 bytes with SHA-256
`b0be3f70f8a4950fde0aec2d237d8af5bbfc156c99079ac11cfb41f386d74107`.

Explicit `recovery_transaction` restores the exact sealed journal bundle, not a new locked build. See [recovery](release-recovery.md).

The same build script is used by Actions. A replay of the compiler is
offline; the production release gate separately fetches and checks the
current rolling release and the pinned policy floor.

## Reproduce mihomo MRS offline

MRS outputs are derived from the exact verified DAT, one `behavior: domain`
file per category. Exact hosts are plain names and suffixes use
`+.example.com` so they match the base domain and its subdomains. The
exporter refuses to publish if mihomo drops, adds, duplicates, or changes
the type of any rule, even when two overlapping entries would match the
same traffic after deduplication.

Before going offline, save the official Linux x86-64 archive pinned in
[`tools/build_geosite_mrs.sh`](../tools/build_geosite_mrs.sh)
and the `geosite_mrs.sha256sum` from the same trusted release as the DAT.
The wrapper checks the archive against its hardcoded SHA-256 before
decompressing and running it. The wrapper builds the Go exporter from this
checkout; install the Go version from `go.mod` and prepare its module cache
before going offline. Given the archive, DAT, toolchain and dependencies
locally, no download is needed:

```sh
bash tools/build_geosite_mrs.sh \
  --mihomo-archive /offline/mihomo-linux-amd64-v1-v1.19.35.gz \
  --dat /offline/geosite_RU.dat --output-dir /tmp/geosite-mrs
cmp /offline/geosite_mrs.sha256sum /tmp/geosite-mrs/geosite_mrs.sha256sum
(cd /tmp/geosite-mrs && sha256sum --check --strict /offline/geosite_mrs.sha256sum)
```

For an already built `geosite-delta` and verified mihomo binary, use
`geosite-delta mrs-build --mihomo /offline/mihomo --dat /offline/geosite_RU.dat --output-dir /tmp/geosite-mrs`.

If you have the downloaded MRS files instead, check the complete file set
and manifest against the DAT's categories without running mihomo. Use the already built trusted `geosite-delta` (no compiler download is needed):

```sh
geosite-delta format-verify-assets --format mrs \
  --dat /offline/geosite_RU.dat --output-dir /offline/published-mrs
```

This command verifies the file set and hashes. For an independent
content check, reproduce the MRS files and compare the trusted manifest
as shown above. The numbered recovery receipt still covers the original
five core files. MRS files and their manifest are separately checked and
sealed with those files before publication.

## Reproduce sing-box SRS

Use Linux x86-64 and the verified DAT with `bash tools/build_geosite_srs.sh --dat /offline/geosite_RU.dat --output-dir /tmp/geosite-srs`. The wrapper downloads pinned sing-box 1.14.9 and checks the archive digest; this wrapper is not an offline download-free entrypoint. For offline use prepare the verified compiler in advance and invoke `geosite-delta srs-build --sing-box /offline/sing-box --dat /offline/geosite_RU.dat --output-dir /tmp/geosite-srs`. Verify the compiler archive against the digest pinned in the wrapper before extracting it. Compare the SRS manifest from the same trusted release. MRS compiler is pinned to v1.19.35.

For byte-for-byte reproduction of an older release, use the compiler pins and wrappers from that release's source revision, not the current main pins.

## Keep a private recovery archive

A pinned download can disappear. After reviewing the lock and materializing
the inputs, create a ZIP in an operator-controlled location:

```sh
go build -mod=readonly -o /tmp/geosite-delta ./tools/geosite-delta
/tmp/geosite-delta reviewed-tree archive-create . domain-list-community \
  data/geosite-inputs.lock.json /backup/geosite-v11.6-inputs.zip \
  < data/geosite-inputs.lock.json
sha256sum /backup/geosite-v11.6-inputs.zip
```

The ZIP contains the reviewed lock, all payloads specified by the trusted lock (9 active after P0; historical archives retain their original 10-source lock) and the v2fly
`data/` tree with its license. It is not a Git checkout or a copy of the Go
toolchain/module cache. The command checks each payload's size and SHA-256
against the trusted lock, verifies the v2fly checkout, and reopens the ZIP to
check it before exposing it. Keep optional operator backup ZIPs outside Git. The service Release CAS below stores verified content-addressed objects, not arbitrary archive uploads.

When updating the locked v2fly revision, first put the new revision in the
lock, check out that exact commit, and run the following command. Review the
new fingerprint alongside the revision, then regenerate the archive.

```sh
/tmp/geosite-delta reviewed-tree checkout domain-list-community \
  "$(/tmp/geosite-delta reviewed-tree ref)"
/tmp/geosite-delta reviewed-tree digest domain-list-community
```

Store its output in `domain_list_community.archive_tree_sha256`. Both the
standard locked build and archive replay check the fingerprint when required
by their mode.

To restore after a source disappears, start with a fresh GeoSite checkout
containing the trusted lock for this snapshot. Use a new output directory
and ensure the checkout has no existing `domain-list-community` directory.

```sh
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local
/tmp/geosite-delta reviewed-tree restore-archive /backup/geosite-v11.6-inputs.zip \
  /tmp/geosite-v11.6-restored < data/geosite-inputs.lock.json
cp -R /tmp/geosite-v11.6-restored/domain-list-community ./domain-list-community
/tmp/geosite-delta reviewed-tree materialize-archive /tmp/geosite-v11.6-restored
go build -o /tmp/ru-geosite-filter ./tools/ru-geosite-filter
bash tools/build_geosite_dat.sh /tmp/ru-geosite-filter
sha256sum geosite_RU.dat
```

The restore rejects unexpected names, duplicate entries, non-regular files,
size mismatches, modified source bytes, and an archive whose embedded lock
differs from the reviewed checkout. It does not run code from the archive.
The two independent v11.6 replays from the restored ZIP both matched the
published DAT byte-for-byte (83,092 bytes, 18 categories, 3,092 RU rules).

See [release recovery](release-recovery.md) if you need a previous published
DAT immediately rather than a source replay.


### Durable reviewed input storage (Incident #129, P1/P2)

The owner selected the public service prerelease `locked-inputs-cas` in this repository. It is separate from `latest-optimized`, numbered releases and the `release` branch. No external VPS, private repository or mount is required. The service release contains `sha256-<digest>` assets for exact payloads and one deterministic ZIP of the v2fly data tree plus LICENSE. A canonical `lock-<SHA256 of exact lock bytes>.json` manifest binds source sizes and SHA-256 and the tree pack identity. Restoration also recomputes the locked tree fingerprint, checks all names, sizes and SHA-256, and screens common credential signatures. Public reads require no secrets; only the trusted main manual workflow has a write token. Raw credentials, VPN material and runtime evidence are forbidden.

Ordinary locked builds and Auto-Promotion resolve verified local snapshot → Release CAS → pinned upstream → fail closed. Only absence of the exact manifest allows fallback for an unchanged lock; a referenced 404, corrupt asset, invalid manifest or other transport failure is fatal. A changed lock must be read back from durable CAS even if a local snapshot is available. Live discovery/LKG freshness and semantic/promotion gates remain independent. The native Go archive and filesystem CAS remain available for explicit offline recovery and disposable tests, not as an admission substitute in PR CI.

**Initial deployment after merge:** run `gh workflow run source-lock-proposal.yml --repo SpeedeMiner/Geosite-ru-light --ref main -f seed_only=true` (Actions → Update source lock → Run workflow, main, seed_only=true, empty candidate). The isolated workflow uses the standard GITHUB_TOKEN with contents:write, checks out exact main, seeds only the exact locked inputs and publishes the manifest last, never overwriting existing assets. The writer readback and a separate read-only runner's public readback (no upstream fallback, no token passed to the reader) must both succeed before the workflow reports success. A future lock-changing PR requires a manual trusted main run with `-f seed_only=true -f candidate=<exact PR HEAD SHA>` before its passive CI can admit the lock. Only the candidate lock data is fetched; no PR code executes in the writer. The proposal remains non-authorizing; semantic review and branch protection still apply.

The 2 GiB / 900-asset cap includes manifests and uploaded objects; an upload that would exceed either limit fails closed. On ingestion or verified re-seeding, the writer deletes only object assets at least seven days old that are not referenced by any admitted manifest or the pending snapshot. All admitted manifests and referenced objects are retained for reproducibility. A malformed or incomplete inventory blocks cleanup. No production release, State, ACTIVE or benchmark changes are involved. Runner-local rehearsal demonstrates no-op replay, not persistence across runners; the first real seed and independent subsequent locked build must be verified after merge.

The historical pinned-license inventory and previous private-backend decision are retained in the Incident #129 handoff (§16–17). The owner authorized the same-repository public Release backend on 12 December; no further license review is a deployment prerequisite under that decision. This does not assert that every upstream has an explicit redistribution license.
