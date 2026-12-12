# Reproduce the GeoSite DAT from reviewed inputs

The build has two modes.

- Pull requests, main pushes and ordinary/publish-only manual builds use
  `data/geosite-inputs.lock.json`. The file fixes the v2fly checkout and
  all 9 active input files by revision, exact size and SHA-256. For GitHub release
  assets the record also carries the release tag, asset ID and upstream
  digest observed at review. The release URL is not a trust anchor: the
  expected bytes are checked after download. A mismatch is a hard failure.
- Daily scheduled runs and full manual rehearsals (schedule 00:00 UTC) build from live sources and compare their hashes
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

Current baseline: rolling 4543 RU, SHA-256 `ba098e91e33193ebb248a195f1fea7362662e45ad6ae8d3ac716fddc8e98b108`. For historical examples below, use the corresponding reviewed checkout and lock (v11.6); do not expect v11.6 bytes from current main. DigneZzZ is not an active input. See [current architecture](architecture.md) and [operations](operations.md).

## Offline replay

Prepare the repository checkout, the Go version in `go.mod` and its
populated module cache. Keep a copy of every payload specified by the trusted lock (ten active at the current baseline; historical locks can differ), using the
`output` filenames in the lock, in a separate directory. The payloads
may come from an earlier verified download or an offline mirror.
Prepare a clean checkout of the locked v2fly commit in
`domain-list-community` before disconnecting.

Then from the GeoSite repository root:

```sh
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local
python3 tools/locked_geosite_inputs.py materialize /absolute/path/to/input-payloads
go build -o /tmp/ru-geosite-filter ./tools/ru-geosite-filter
bash tools/build_geosite_dat.sh /tmp/ru-geosite-filter
sha256sum geosite_RU.dat
```

This checks the v2fly commit and tracked data, then stages the files before
installing the verified inputs. For the historical v11.6 checkout (not current main), the final DAT is
83,092 bytes with SHA-256
`b0be3f70f8a4950fde0aec2d237d8af5bbfc156c99079ac11cfb41f386d74107`.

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
decompressing and running it. Given the archive and DAT locally, no download
is needed:

```sh
bash tools/build_geosite_mrs.sh \
  --mihomo-archive /offline/mihomo-linux-amd64-v1-v1.19.27.gz \
  --dat /offline/geosite_RU.dat --output-dir /tmp/geosite-mrs
cmp /offline/geosite_mrs.sha256sum /tmp/geosite-mrs/geosite_mrs.sha256sum
(cd /tmp/geosite-mrs && sha256sum --check --strict /offline/geosite_mrs.sha256sum)
```

If you have the downloaded MRS files instead, check the complete file set
and manifest against the DAT's categories without running the compiler:

```sh
python3 tools/build_geosite_mrs.py verify-assets \
  --dat /offline/geosite_RU.dat --output-dir /offline/published-mrs
```

This last command verifies the file set and hashes. For an independent
content check, reproduce the MRS files and compare the trusted manifest
as shown above. The numbered recovery receipt still covers the original
five core files. MRS files and their manifest are separately checked and
sealed with those files before publication.

## Reproduce sing-box SRS

Use Linux x86-64 and the verified DAT with `bash tools/build_geosite_srs.sh --dat /offline/geosite_RU.dat --output-dir /tmp/geosite-srs`. The wrapper downloads pinned sing-box 1.13.12 and checks the archive digest; this wrapper is not an offline download-free entrypoint. For offline use prepare the verified compiler in advance and invoke `python3 tools/build_geosite_srs.py build --sing-box /offline/sing-box --dat /offline/geosite_RU.dat --output-dir /tmp/geosite-srs`. Verify the compiler archive against the digest pinned in the wrapper before extracting it. Compare the SRS manifest from the same trusted release. MRS compiler is pinned to v1.19.27.

## Keep a private recovery archive

A pinned download can disappear. After reviewing the lock and materializing
the inputs, create a ZIP in an operator-controlled location:

```sh
python3 tools/geosite_input_archive.py create . domain-list-community /backup/geosite-v11.6-inputs.zip
sha256sum /backup/geosite-v11.6-inputs.zip
```

The ZIP contains the reviewed lock, all payloads specified by the trusted lock (9 active after P0; historical archives retain their original 10-source lock) and the v2fly
`data/` tree with its license. It is not a Git checkout or a copy of the Go
toolchain/module cache. The command checks each payload's size and SHA-256
against the trusted lock, verifies the v2fly checkout, and reopens the ZIP to
check it before exposing it. Use private storage for the upstream payloads.
Do not add the archive to Git or publish it as a release asset.

When updating the locked v2fly revision, first put the new revision in the
lock, check out that exact commit, and run the following command. Review the
new fingerprint alongside the revision, then regenerate the archive.

```sh
python3 tools/geosite_input_archive.py fingerprint domain-list-community
```

Store its output in `domain_list_community.archive_tree_sha256`. Both the
standard locked build and archive replay check the fingerprint when required
by their mode.

To restore after a source disappears, start with a fresh GeoSite checkout
containing the trusted lock for this snapshot. Use a new output directory
and ensure the checkout has no existing `domain-list-community` directory.

```sh
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local
python3 tools/geosite_input_archive.py restore /backup/geosite-v11.6-inputs.zip /tmp/geosite-v11.6-restored
cp -R /tmp/geosite-v11.6-restored/domain-list-community ./domain-list-community
python3 tools/locked_geosite_inputs.py materialize-archive /tmp/geosite-v11.6-restored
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


### Durable reviewed input storage (Incident #129, P1/P2 proposal)

The existing verified private archive is the seed format. An owner-controlled persistent private filesystem can be populated with `python3 tools/geosite_input_archive.py ingest-store ARCHIVE STORE`; its content-addressed objects use SHA-256 filenames, and a canonical manifest keyed by the exact reviewed lock SHA-256 binds provenance and per-file sizes/digests, including the v2fly data tree and LICENSE. Re-ingestion deduplicates exact bytes; the total store is capped at 2 GiB and no automatic eviction is permitted. `restore-store STORE DESTINATION` independently checks every object and the reviewed lock/tree before exposing the snapshot.

Resolution for ordinary locked builds and promotion worktrees: verified restored local snapshot (optional `GEOSITE_LOCKED_SNAPSHOT_DIR`), then persistent private store (`GEOSITE_DURABLE_INPUT_DIR`), then pinned upstream, otherwise fail closed. A present corrupt snapshot or manifest is fatal; a missing exact snapshot is not a license to use LKG or replace the lock. PRs changing the lock must verify the durable store itself. The lock proposal remains non-authorizing. Live discovery and Tier-2 LKG freshness remain independent.

**Rollout prerequisite:** private persistent storage must be provisioned and the exact reviewed set seeded/read back. The public Git branch and public release assets are not acceptable for the unreviewed raw upstream corpus; public repository visibility is not redistribution permission. GitHub-hosted ephemeral runner paths, caches and expiring artifacts are not durable storage. This PR does not provision a private mount or redistribute the actual upstream inputs. Until that prerequisite and CI/replay acceptance are met, do not merge or claim operational durability. Repository license metadata is only preliminary: GPL-3.0 Runetfreedom; MIT Hydra, w1zardz, Kyoresuas, v2fly; no detected license for GrimBird, Kirill, Davoyan; NOASSERTION for mvrvntn and Yularzhi. Confirm actual pinned revision licenses, notices and derived corpus obligations before redistribution or durable retention. Never put credentials, VPN material or runtime evidence in the store.

#### Pinned-source license review and backend boundary (2026-12-12)

Recursive Git Trees API inventories at all ten exact locked revisions were complete (not truncated). At these revisions, v2fly and Hydra contain MIT LICENSE (blob `1f086538ba3a1d26f46ec44cfda12c2a0c4753a6`); w1zardz contains MIT LICENSE (`0322ac633f9d0adf2d136f8f6414f8df63558b6d`) and NOTICE (`ae6eea58eff9d61fca087ec01694e47b5962a0db`); Yularzhi contains MIT LICENSE (`afa0c9bc7d91215ba0f9c8fd60423aed37b45cc2`), but its pinned README explicitly limits MIT to build code and directs readers to the original aggregated sources' licenses. No LICENSE/COPYING/NOTICE/COPYRIGHT file was found in the exact locked trees of Runetfreedom, GrimBird, mvrvntn, Kirill, Davoyan or Kyoresuas. A default-branch license badge cannot prove the redistribution rights for an aggregated pinned DAT. MIT notices alone also do not establish all third-party corpus rights.

Consequently, neither a public service branch nor public release assets may be treated as an approved store for the complete raw corpus. A private persistent mount requires explicit owner provisioning and retention/rights review, including isolation from untrusted PR code. The runner-local rehearsal deliberately uses a temporary private directory and uploads only a digest-only report, never the archive or CAS objects. It verifies a real nine-source+v2fly exact-lock readback and the no-op promotion validation path, but cannot certify survival across runners or a real eligible promotion. No credential material is added to manifests: exact schema keys and public pinned URLs only. Ingest/readback screen common credential signatures without emitting values; this bounded check is not proof that every unknown secret format is absent.

CAS publication uses fsync on object data and directories before the manifest; pending crash files count against the 2 GiB cap and are not automatically deleted. New-lock checks on PR compare its exact base parent; on push they compare the actual pre-push SHA (including multi-commit pushes). This prevents an ordinary direct-push build from publishing a changed lock without verified storage; branch-protection enforcement and trusted private mount setup remain owner-side prerequisites.
