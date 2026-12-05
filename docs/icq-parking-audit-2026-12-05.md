# ICQ / parking audit — evidence collection (2026-12-05)

Scope: rolling Light DAT, 18 categories, explicit domain/full rules and the pinned quarantine snapshot; no requests within the 18 compacted RU roots. This is a read-only research stage, not an exclusion approval. The existing release gate and production workflow are unchanged.

The isolated PR workflow validates the rolling checksum, materializes verified locked input bytes, records matching source categories and selected manifest membership, and probes public HTTPS addresses using strict certificate and hostname verification. Redirects are bounded and re-resolved; no HTTP downgrade, private addresses, or credentials. Every result includes rule type, category, DNS, HTTP response, redirect hops, IP, and page markers when available.

A timeout, certificate failure, restricted response, empty page, or generic lander alone is not proof of retirement. Even a strong parking/expiry marker is a candidate for separate review; a suffix must be checked for active descendants and shared infrastructure. The audit does not establish registration expiry through RDAP, nor comprehensively enumerate unseen descendants. The initial inventory uses one GitHub runner vantage; regional/VPN confirmation and registry-level evidence are required before disputed removals.

No routing change, auto-promotion, publication, or quarantine state write is authorized by this stage. Existing normal PR CI remains required. Results will be in the PR Actions artifact; an incomplete run must not be interpreted as a full audit.
