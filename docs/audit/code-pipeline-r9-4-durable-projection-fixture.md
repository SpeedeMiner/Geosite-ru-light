# R9.4 — durable projection policy regression (H12)

Independent draft based on main 3aeef354ea9aae7c06753e77b4c286132fc1d096.
R9.3 #103 CI 48289384890 succeeded.

Read-only artifact metadata: historical run 47613310280, artifact
15972331860 geosite-ru-main-blocked-update-review, 86393 bytes,
archive digest sha256:1ee5bd6cd1be7dc57a7ce90ef94c392dc8c84e4f60c16445a5f4a925ee9234f4,
expires 2026-12-20 05:30:06 UTC, not expired at inspection.
Existing TestReplay515 checks rolling/projected historical DAT SHA
945e9f451bfccb66a0f4a4d04f861e8ba494acdb507de051a418eb5344b83087,
RU=4540, EPICGAMES=27, BLOCK=44, 18 categories and 11 research additions.
This PR does not download the archive, reproduce those full bytes or
redistribute upstream datasets.

Add TestDurableReplay515Policy to ordinary Go tests. Generated minimal
18-category fixture uses ten named proposals from the existing regression
plus one broadening parent (11 effective additions), an existing exact
host masked by the parent, two historical local pins (geoip.nekudo.com
and artstation.com), protected BLOCK and HOLD/reject ledger decisions.
Verify actual local pin files. Unrepaired projection fails independent
release gate, repaired research remains unapproved, final projection
matches synthetic rolling bytes exactly and passes strict rolling/floor
checks. Assert exact host not widened. No network, artifact or special
environment variables needed. This is coverage of the modeled failure
modes, NOT bitwise equivalence to the original historical experiment.
Do not use synthetic DAT as a candidate, publication receipt or VPN plan.

Existing exact replay remains available on original same-repository
fix/daily-approved-publication PR with explicit historical-replay-515
label while the retained artifact exists. No label means current
semantic report/ordinary workflow rather than injecting historical
research data. No change to other live eligibility logic; integrate
with R1/R6 separately. No production dispatch or release writes.
One-time rehearsal workflow left unchanged pending separate retirement.
Next R9.5: reviewed source lock proposal generation; no auto-approval or
lock mutation. Real artifact replay not executed during this PR.
