# R4.1 — promotion transaction preparation journal

Foundation only; not wired into the production workflow. This does not grant
authority to apply, publish or recover. Existing publication and promotion
behavior is unchanged.

The future orchestrator must first construct both validated target commits
locally, before updating either production ref. The journal descriptor binds
the original main and state refs, their exact target commits, the original
promotion receipt bytes, the validated DAT and bundle SHA-256, the original
rolling and floor anchor digests, cycle, run and attempt. The floor digest is
a supplied binding, not independently revalidated by this module. The original
semantic and independent release gates remain mandatory.

The immutable Git ref is
`refs/heads/automation/promotion-transactions/<transaction-id>`, where the ID
is the SHA-256 of canonical descriptor bytes. Its tree contains only
`transaction.json` and the 43 derived release assets plus their manifest in
`bundle/`. Its two parents retain the exact target main and target state
objects. No raw upstream input archive, credentials, new raw VPN observations
or executable journal code is copied into the journal tree. The target commits
retain their ordinary Git ancestry, including state data. Review retention,
repository visibility and access before activating this scheme. Git storage
survives expiration of Actions artifacts as long as the ref is retained;
this is not an independent backup or a guarantee against repository deletion.

Write is create-only using an empty expected lease, after exact ref checks,
trusted main event/run/attempt checks, target ancestry and receipt binding,
and verification of every stored asset. The newly persisted object is fetched
and independently checked, including strict tree membership and all hashes.
An already existing identical transaction is reusable; it is never overwritten.
Git write acknowledgment failure is distinguishable by fetching the same ID.
The record is not a cryptographic signature and cannot protect against a
malicious writer with equivalent privileges.

Read-only observation of the production ref pair classifies PREPARED,
MAIN_COMMITTED, BOTH_COMMITTED_UNVERIFIED or REF_CONFLICT. These are observations,
not atomic snapshots or durable transition records. In particular, both target
refs do not establish delivery; no VERIFIED state exists yet. No automatic
push, rollback, republish or cleanup is performed.

## Acceptance before integration

- Run local bare-Git regression fixtures, including clean clone round-trip,
  interrupted main/state updates, stale refs, byte tampering and lost confirmation.
- Establish a serialized writer contract and a pending-journal guard BEFORE
  any normal rolling publish or new promotion; existing historical receipts
  need separate compatibility handling.
- Require exact compare-and-swap of production refs, independent full delivery
  verification (81/81), durable completion markers and fail-closed recovery
  across publisher asset deletion/upload failures. Do not infer delivery from
  Git refs or treat any missing asset as authorization.
- Add fault injection for each production write boundary and tested recovery of
  the exact sealed bundle, not a new build. Review retention and branch rules.
- Keep promotion gates, immutable numbered releases and no-op semantics unchanged.
