# R9.3 — report-only draft reconciliation (H14)

Independent draft based on main 3aeef354ea9aae7c06753e77b4c286132fc1d096.
R9.2 #102 initial CI 48288572867/48288572895 failed because the comparison
test omitted two unchanged missing-day incidents. Corrected test at
c4cc59c324efc7721f97b865ffabd6d0a3b89951; watchdog rerun 48288959245
succeeded; main CI 48288959305 pending at inspection.

Review publisher now checks the existing draft body against the exact
generated body reconstructed from its linked report commit. Require the
link to be current or ancestral, bot author/subject and report-only
first-parent diff, regular bounded report blob. Reject changed body before
updating report branch (including safety cap review). New report commits
record original workflow run ID in commit message trailer. On retry of
unchanged report after interrupted push->PATCH/create, reuse commit and
original run link rather than falsely claiming the retry generated it.
Legacy generated body may be reused; legacy orphan with unchanged report
and no run provenance requires manual reconciliation. Legacy run link is
not cryptographically verified. New trailer is provenance metadata, not
an attestation. Reports compared byte-for-byte as text rather than stripped.

Before creating or PATCHing draft, recheck current main and branch,
verify no duplicate open draft and existing body/head unchanged. Read
back exact expected body/head/ref afterwards. Lost write response fails
the current invocation; next invocation reconciles observed state instead
of blindly retrying PATCH. Commands have 60s timeout, bounded report reads.
Keep report-only FF push, no force/deletion/merge or rule/state writes.
Eight additional regression methods use local bare Git and mocked REST:
interrupted create/PATCH, lost PATCH reply, manual body edits, changed
run link, legacy orphan/reuse, safety cap body protection.

Limitations: GitHub REST body PATCH has no implemented atomic conditional
write; external edits between final read and write may still race, and
post-write confirmation can detect but not roll back conflicts. Existing
bot author/subject checks are not signatures. No change to global cap
configuration in this single-process tool. No recovery of historical
orphan provenance by guessing. Manual close/reopen policy unchanged.
No live Review PR update or production merge. CI only. R9.4: durable
historical regression fixtures and draft-only update proposals.
