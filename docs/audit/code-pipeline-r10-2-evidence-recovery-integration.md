# R10.2 — combined strict evidence and durable promotion transactions

Parent integration #106 6a514c74997bf16027d53cca3ce4ecfe24a80bf5
passed CI 48293214232. Common main baseline
3aeef354ea9aae7c06753e77b4c286132fc1d096.

Integrate complete R3 #77–79 stack at
ceea34702890d59884b49c7b33713ae969df19be and complete R4 #80–85 stack at
fb71d9a275c3e93295d17d5576eb0581af59c725. The integration commit
975e54aa49683c4a50f441f868b97e5e4b079e4f has #106 as first parent plus
both exact stack tips. Tree 5af7473bc0f5b89f9d879905f9b0d40f1e1fa118.

All three workflow patches independently reconstructed against exact
common base and verified equal to source head content. Combined 32
nonoverlapping edits; no manually dropped hunk. Other 26 files use
the original Git blob IDs. R3 and R4 share only blank.yml in their
base comparisons. Inspected integrated quarantine step: collect report
hash, cycle key, preparation receipt hash and exact push verification
remain; journal guard runs before preparation and push. R1 centralized
research eligibility is retained in collector, together with R3 report
output and strict checks. R4 recovery lane remains separately guarded
and shares the production concurrency lock; ordinary PR no writes.

## Deployment blockers (not solved by a green integration CI)

- R4 explicit recovery dispatch is a recovery primitive, not a fully
  autonomous production recovery scheduler. An interrupted transaction
  can block ordinary production until recovered. Before rollout implement
  bounded automated reconciliation on the scheduled main path, using
  the same serialized writer group and exact active journal validation.
  Never bypass a conflicting/stale transaction, fabricate receipts or
  rebuild a sealed bundle with new inputs. PREPARED and committed phases
  require distinct valid recovery context; no new manual source approval.
- R6 balanced partition must be integrated into strict R3 collector,
  retaining exact ordered plan rows, receipt identity and two independent
  exits. R7 state reader must be integrated into journal target validation
  before any compact-state migration. Compact writes remain disabled.
- Local tests exercise Git transaction semantics; actual GitHub multi-ref
  atomic push capability and fault recovery still require isolated
  verification. GitHub release asset/tag/CDN operations are not one
  atomic transaction. No assertion of production recovery proof.
- Preserve autonomous live source ingestion, existing semantic/format
  gate and Auto-Promotion; routine publication requires no owner approval.
  Production refs remain unchanged. No live VPN, recovery dispatch,
  promotion or merge initiated in this integration.
