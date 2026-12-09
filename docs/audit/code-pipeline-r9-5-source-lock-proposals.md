# R9.5 — source lock proposals (C15)

Independent draft based on main 3aeef354ea9aae7c06753e77b4c286132fc1d096.
R9.4 #104 CI 48290419904 succeeded.

Read-only proposal generator covers the ten existing sources and v2fly.
Seven raw sources resolve their configured branch to an exact commit
before fetching pinned bytes. Runetfreedom additionally checks the
checksum sidecar from that same commit (4 KiB limit). Three release
sources resolve the latest non-draft/non-prerelease release and its tag
commit, require exactly one named uploaded asset with ID, size and
SHA-256, download the explicit tag URL and verify actual bytes; re-read
release metadata and tag commit before accepting. If an upstream changes
during observation, has no digest or uses a new source kind, fail closed.
v2fly uses an isolated checked-out revision with clean data/LICENSE and
the existing tree fingerprint. Existing lock parser validates the proposal.
Three workers, 128 MiB per source, 256 MiB final aggregate payload cap,
bounded API and transfer timeouts; the aggregate cap is checked after
downloads, not a hard peak disk bound.

Report old/new pins, byte changes, sizes, reviewed/proposed lock SHA-256
and tree identity. authorization=false, semantic_gate_verified=false,
offline_recovery_verified=false, baseline_change_requires_review=true,
rolling_publication_gate_effect=none. Only proposal
metadata retained; fetched upstream datasets stay temporary and are not
published. Source bytes and release metadata establish observed identity,
not trust in content or immutability of a future tag/asset. A clean v2fly
checkout is assumed to come from the workflow's configured repository.
No actual build, semantic gate, private archive/recovery or source
attribution claim from this tool. Those apply to replacing the reproducibility baseline, not to routine
rolling publication.

## Corrected policy — autonomous rolling publication

Owner correction on 2026-12-09: routine production must require no manual
source-update approval. The existing main scheduled pipeline already
fetches live sources daily, applies projection and independent semantic
gates, verifies formats and publishes eligible rolling output and CDN
automatically. Auto-Promotion validates new exact rules and reviewed
exclusions using the existing evidence and safety caps. Preserve all of
these mechanisms. The separate proposal is exclusively an observation of
potential reproducibility baseline changes, not a production prerequisite,
approval gate or replacement for automatic live ingestion. Never require
this proposal to succeed before rolling publication. Preserve the trusted
historical lock and immutable numbered releases separately.

Schedule the read-only metadata proposal weekly (Monday 14:23 UTC), with
optional manual observation. Five regression methods cover exact raw URL,
pinned checksum, asset digest/size and drift, malformed metadata, no
authorization and no rolling gate effect. No automatic PR creation or
baseline mutation. Routine rolling publication remains automatic without
the owner's intervention. Unverified changes follow existing automatic
research/quarantine/retry and safety policy; no relaxation of coverage
or evidence gates. Live compatibility not yet tested. No production
dispatch or merge performed by this PR.
Next R10: integration of dependent stacks, comparative benchmarks,
fault injection and explicit rollout decision.
