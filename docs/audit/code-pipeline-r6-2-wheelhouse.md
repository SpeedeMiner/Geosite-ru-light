# R6.2 — sealed same-run Python wheelhouse

Stacked on #89, HEAD 836a7cd5; CI 48263544696 passed build, corporate audit
and real VPN toolkit build/artifact round-trip. No live VPN in that CI.

Keep the original direct dependency pins (aiohttp 3.11.18, dnspython 2.7.0,
publicsuffix2 2.20191221) in a tracked requirements file. Resolve once in the
toolkit job using pip download with binary-only distributions. The exact
transitive versions remain resolver-selected each run, but every shard uses
the same sealed wheel bytes. This is not a cross-run dependency lock.

Toolkit schema 2 binds the requirements bytes, Python implementation,
full version, ABI and platform, plus each wheel filename/size/SHA-256.
Reject unexpected paths, non-wheels, symlinks, missing manifest digest,
wrong attempts or platform, more than 64 wheels or over 128 MiB total.
The previous three binary/inventory files and pinned checkout checks remain.

Each measurement runner retains apt/OpenVPN/iptables, a separate venv and
adapter unit tests. Verify toolkit again after apt (interpreter may change).
Install only the verified wheel paths and tracked direct pins with
--no-index --no-deps --only-binary=:all:, then pip check. No fallback to
online installation, older attempts or unverified wheels. Actual PR
round-trip also creates a new venv, installs the wheelhouse offline,
runs pip check and the pinned adapter tests without VPN sessions.

The build producer still trusts its configured package index as before;
artifact hashes are same-run integrity, not an independent PyPI signature.
Python version drift or missing compatible wheels fail closed. The
verification is not a sandbox against hostile concurrent filesystem writes.
No system-package cache, prebuilt venv, root filesystem sharing or change
to VPN evidence rules. Compare full DAG and runner-seconds after combined
CI and authorized rehearsal; extra artifact transfer may offset savings.
Reconcile R1/R3/R4 and R6.1 before deployment. No production dispatch or
external repository changes.


## Follow-up: PSL no longer executes from the Python wheelhouse

PR #148 / S08.20 supersedes the historical `publicsuffix2` wheel entry above.
The exact Mozilla 2019-12-21 PSL bytes are now stored with `geosite-delta`,
converted once using the original Python IDNA-2003 behavior, sectioned as
ICANN and PRIVATE, and hash-checked by the Go loader. The MPL-2.0 license is
tracked beside the snapshot. Both files are part of the sealed toolkit identity;
maintenance and registration consume the native Go batch command.


## Follow-up: native same-run toolkit; Python wheelhouse retired (PR #148, S10.1)

The pinned external VPN transport (`runner.py`, `vpn_gate.py`, `vpnobratno_get.py` and its audit helpers) was checked at its exact pinned commits. Its imports and adapter tests use the Python standard library; neither `aiohttp` nor `dnspython` has a consumer. The requirements file, package resolver/download, wheelhouse, offline pip installation and `pip check` were therefore removed. The Python transport itself remains intentionally Python; runners retain an isolated `venv --without-pip` so system site-packages cannot silently become new runtime dependencies.

The sealed toolkit now uses manifest schema 3 and the native `geosite-delta vpn-toolkit` commands. The manifest covers exactly `utls-probe`, `vpn-inventory`, `geosite-delta` and `inventory.tsv`; no extra paths or wheels are admitted. Create/verify run from a trusted checkout-built binary, bind the exact source SHA, run/attempt/event, pinned repository/input identities, PSL snapshot/license, Python implementation/version/ABI/platform and independent manifest SHA. Runtime-only consumers additionally check the current source/run and Python/PSL identity. The full verifier used by the offline artifact round-trip and VPN measurement restores execute permissions for the three binaries only after verifying the exact checkout context and every file digest. Runtime-only verification in auto-promotion and maintenance is non-executing; quarantine uses the explicit `--execute-delta` flag and restores permission only for the verified native delta. This separation prevents maintenance/promotion paths from executing downloaded toolkit binaries.

The VPN transport and its test suite still run inside isolated no-pip venvs. This retires third-party Python packages and artifact wheel transfer without claiming the pinned VPN transport has itself been migrated to Go or that live VPN/CT acceptance has passed.
