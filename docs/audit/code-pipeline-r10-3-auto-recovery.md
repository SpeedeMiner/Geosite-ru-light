# R10.3 — autonomous scheduled promotion recovery

Parent #107 at 891f8d2e5ba35310fddbd4b5e633552dacfe93a3 passed
CI 48294335321. This integration preserves R1–R4 and adds scheduled
recovery under the existing serialized production concurrency group.

A scheduled invocation on exact current main runs the recovery job
before the normal build. The job checks the real event payload, main
ref and checkout SHA, numeric current run/attempt, and singleton active
pointer. No active pointer (double checked) => disposition=idle;
only this disposition allows the normal scheduled build to proceed.
Explicit manual recovery remains supported and exclusive. Ordinary PR,
push and ordinary manual workflows proceed when recovery is skipped.
No new manual approval for routine source updates.

For a valid v2 active journal:
- PREPARED: verify exact prepared refs, unchanged release baseline,
  immutable journal, target objects and sealed bundle. Atomically apply
  the two prepared refs with existing leases, retain ACTIVE, return
  refs_committed. No new build or publication from the old checkout.
- BOTH_COMMITTED_UNVERIFIED: current checkout must equal exact target
  main. Restore the original bundle, classify/recheck release metadata,
  invoke rolling-only publisher, independently verify all 43 release
  and 38 CDN downloads, atomically persist completion and remove ACTIVE.
  Return delivery_verified only after completion ref readback.
- Any conflict, invalid descriptor, stale checkout, missing journal,
  unexpected release version or failed delivery: fail closed; do not
  produce idle or start a new build. Schedule-alert includes recovery.

The scheduled context uses the actual schedule event and current run
identity; the transaction ID is read from the validated active record,
not from a workflow input or guessed from main. Recovery mode is scoped
to the dedicated job; original manual dispatch validation preserved.
No event/run spoofing or changes to numbered releases.

Four new local Git/mock tests exercise exact-current-main idle,
two scheduled invocations with actual local atomic refs, incomplete
81-download evidence retaining ACTIVE, successful completion,
conflicting State and mismatched recovery context. Static workflow
test checks idle-only dependency. No live writes in PR.

Limitations: a PREPARED recovery consumes one scheduled cycle, delivery
occurs on a subsequent invocation at target main, and normal research
resumes on the next idle cycle. There is one extra runner job per daily
schedule; measure overhead. GitHub may delay/drop scheduled runs.
Actual GitHub atomic multi-ref support and release/CDN fault handling
remain deployment tests; local bare Git and mocked transport are not
production proof. Full target semantic reconstruction and integration
with R7 state codec remain outstanding. R9 watchdog must distinguish
recovery-only success from ordinary completed build and independently
verified delivery when integrated. Conflicting/corrupt journals require
diagnosis rather than automatically discarding the lock. No production
dispatch, merge, or mutation performed.
