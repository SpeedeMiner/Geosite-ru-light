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
offline_recovery_verified=false, requires_review=true. Only proposal
metadata retained; fetched upstream datasets stay temporary and are not
published. Source bytes and release metadata establish observed identity,
not trust in content or immutability of a future tag/asset. A clean v2fly
checkout is assumed to come from the workflow's configured repository.
No actual build, semantic gate, private archive/recovery or source
attribution claim from this tool. Those are mandatory before a reviewed
lock update can be accepted.

Separate manually dispatched main-only read-only workflow; PR tests
offline. Five regression methods cover exact raw URL, pinned checksum,
asset digest/size and metadata drift, malformed metadata, no authorization.
No automatic PR creation, issue mutation, source lock replacement,
approval changes, schedule, release publication or production dispatch.
The manual workflow is deliberately a first stage, rather than a bot
with write permissions. Live upstream compatibility remains untested;
no fallback to unverified release metadata.
Next R10: integration of dependent stacks, comparative benchmarks,
fault injection and explicit rollout decision.
