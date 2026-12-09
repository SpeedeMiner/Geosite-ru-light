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

## R4.2a — active lock and atomic application foundation

The singleton `refs/heads/automation/promotion-active` is created atomically
with the immutable transaction ref by `persist_prepared(..., activate=True)`.
The default non-activating API remains available for isolated tests. A second
transaction is refused. `apply_active(transaction_id)` verifies the exact
journal and initiating run and pushes main and State together with Git
`--atomic` and exact expected leases. There is no sequential fallback. A
server-side hook rejecting either update rejects both; loss of confirmation
requires observing the existing transaction, not creating a replacement.
The lock remains after both refs move; that is not a delivery confirmation.

The ordinary production workflow now checks for any active ref at build entry,
again before ordinary publication, State prepare/push and Auto-promotion.
A malformed active ref is still blocking. Failed remote queries are fatal.
These are cooperative guards, not a GitHub server-side ACL; older workflow
versions and external writers can bypass them. Normal production remains on
the existing serialization group. No active ref is created by this PR's
workflow; no activation/atomic-apply calls have been wired to Auto-promotion.
The legacy transaction remains unchanged until the next integration step.
Before enabling: add publisher authorization for the exact active transaction,
verified delivery completion and durable marker, recovery for interrupted
publication and explicit handling of stale/abandoned locks, and retest with
R1/R2/R3 combined changes. Do not delete the active ref to bypass a failure.

## R4.2b — integrated same-run promotion and durable completion

The production apply path proposed here replaces the old sequential writer.
After existing full build and semantic gates, construct both target commits,
create and confirm the immutable journal + active ref, then atomically update
main and State with exact leases. The shell publisher independently checks
that either there is no active transaction (ordinary publication), or the
request matches the active transaction, originating run/attempt, both target
refs, rolling-only mode, original rolling digest and exact sealed bundle.
No journal tree is executed. Publication is still the existing shell path;
numbered assets are not modified by the active promotion lane.

After the publisher succeeds, completion verifies all 43 rolling release
asset hashes and metadata, the exact rolling tag, all 38 raw Git blobs, and
independent SHA-256 downloads (43 GitHub Release + 38 jsDelivr). Recheck
metadata/refs before recording completion. A canonical delivery.json commit
with the journal as its parent is stored at
`refs/heads/automation/promotion-completed/<transaction-id>`. Creation and
removal of promotion-active are one atomic Git push with exact leases.
A failed check or rejected completion push retains the lock. A lost push
acknowledgment can be reconciled by reading the immutable completion ref.

This proposal does not activate anything in main until merged. Only the exact
initiating run can execute or complete a transaction today. No automatic
recovery or cross-attempt continuation exists yet; a failed promotion leaves
production paused until a reviewed recovery path is available. The publisher's
missing-DAT/partial-upload replay behavior is unchanged. Do not merge this
integration before R4.3 recovery is reviewed and combined CI and repository
rules/atomic support have been verified. Git ref guards remain cooperative;
manual external writers and stale workflow versions are outside the lock.
The 81 downloads are a point-in-time verification, not continuous delivery
monitoring. Tests simulate network delivery and real local Git updates; no
production delivery or GitHub multi-ref acceptance has been exercised.

## R4.3a — recovery baseline and read-only exact replay preflight

New prepared descriptors use schema 2 and pin the original rolling release ID,
tag commit, raw release branch commit, and all original release asset SHA-256
values. Capture verifies the original rolling DAT anchor and exact raw tree;
recheck the complete baseline before the active journal push. Old schema-1
journals remain readable, but cannot authorize recovery without this baseline.

For diagnosis in a trusted checkout (read-only GitHub credentials are enough):

```sh
python3 tools/promotion_transaction_journal.py recovery-preflight /new/bundle \\
  --transaction-id <exact-active-transaction-sha256>
```

The destination must not exist and its parent must exist. Restore the exact
43 assets plus manifest from Git blobs, not source inputs, a fresh build or
an expired Actions artifact. Verify all hashes before renaming the temporary
bundle. The preflight only accepts the exact active journal and exact already
committed main/State pair. It prints missing, replace and obsolete files,
including an explicitly missing DAT. The release must have its original ID,
its old or target tag, and either the original raw tree or the direct child
containing the full candidate runtime tree. Every visible release asset must
have its pinned old or candidate digest; unexpected names, duplicate names,
null/starter digests, third versions and unexpected refs fail closed.

This is diagnosis and exact restoration only. It never updates a release or
clears the lock. On a failed remote-state check a locally restored bundle may
remain, but is not authorization to publish. Cross-run write authorization,
missing-DAT upload, PREPARED recovery/abandonment, stale workflow exclusions,
completion acknowledgement reconciliation, and explicit recovery dispatch
remain R4.3b. A paused repository stays paused until a reviewed recovery lane
exists. No automatic repair of ambiguous starter assets; no numbered release
writes. Do not merge the integrated R4 series before these gates and combined
CI pass.

## R4.3b — explicit recovery dispatch for committed transactions

The main workflow accepts a string `recovery_transaction` input (exact 64-hex
transaction ID). On a main workflow_dispatch with this input, the normal
build and dependent jobs are skipped. The recovery job shares the same
workflow-level production concurrency group. It requires the real event
payload to select that exact transaction and disallows full_weekly_run and
promotion_publish_only. A new run/attempt is recorded honestly; the old
run identity is not spoofed. Existing schedule and ordinary dispatch paths
are unchanged.

Only a schema-2 active journal with both exact target refs and an exact
target-main checkout may be resumed. Restore the 43 files and seal directly
from Git, validate all existing release assets against old/new digests and
check the original release ID, old/new tag and original/exact child raw
branch. Revalidate the actual release metadata snapshot used by the shell
publisher, pin the raw clone revision and recheck before rolling uploads.
Missing DAT is allowed only in this recovery lane, after journal validation;
ordinary publication still requires the DAT anchor. Use rolling-only mode,
never numbered publication. Unchanged files are not uploaded. The existing
publisher's idempotent uploads and obsolete ruleset removal are reused.
Recheck after publishing and require full delivery (43 + 38 downloads)
before atomically writing completion and clearing the lock. The completion
receipt includes the original run and the recovery run/attempt.

After deployment and separate authorization, invocation is via Actions >
Build Ultimate Light RU Geosite > Run workflow (main), with only the exact
recovery_transaction input populated. This PR does NOT execute that dispatch.

Limits: PREPARED (neither ref updated), legacy partial-main commits,
changed refs, unknown digests, missing/invalid baseline and starter assets
with null digest remain blocked for reviewed manual reconciliation. A lost
completion acknowledgment leaves the durable completion ref readable, but
this entrypoint does not automatically report an already completed transaction
as success. API and Git ref checks are not atomic against external privileged
writers; the serialized workflow contract is mandatory. This lane does not
create another journal or re-run semantic validation against new inputs.
No automatic scheduled recovery or blind rollback is introduced. Tests use
local Git and mocked remote transport, not live GitHub release mutations.
Before activation, combine and retest R1–R4, review GitHub branch rules and
actual atomic multi-ref support, and design a supervised PREPARED recovery /
abandonment path. Never clear the active pointer merely to bypass failure.

## R4.3c — prepared resume and completion acknowledgment reconciliation

Supersedes the PREPARED and acknowledgment limitations above. The same explicit
recovery_transaction dispatch can resume a schema-2 PREPARED journal, provided
its original main and State still match, the checkout is exactly base main,
and the complete original rolling baseline is unchanged on repeated checks.
The existing atomic CAS writes the two previously validated commits. This
first dispatch deliberately does not publish, and prints delivery pending;
active remains set. Dispatch the same ID again from the new main to restore and
publish. This two-dispatch approach avoids spoofing GITHUB_SHA or executing
code from a journal tree. A rejected atomic push leaves PREPARED intact.

If no active pointer exists, recovery checks the immutable journal and exact
completion ref, the completion commit parent, strict one-file tree, canonical
receipt bytes and exact identity/counts. It only reports current verification
when the two target refs still match, the release snapshot still matches the
receipt, and all 81 downloads match again. This is read-only; it neither
recreates a lock nor republishes or writes a second completion marker. A
historical completion receipt is not proof of current delivery.

Ambiguous assets with null/missing digests, third versions, partial main/State,
changed baselines, unrelated active transactions and malformed completion
markers remain blocked. No blind removal of a starter upload or active lock,
no automatic scheduled retries, and no automatic abandonment are introduced.
These exclusions are intentional until a reviewed operator procedure establishes
what is safe to remove. The prepared resume may remain paused if the baseline
has drifted; this is fail-closed, not an automatic rollback.

CI covers local Git and mocked external delivery. Before deployment, combine
R1–R4, test the full stack, and verify actual branch rules and multi-ref support.
No production dispatch or live delivery was performed in this change.
