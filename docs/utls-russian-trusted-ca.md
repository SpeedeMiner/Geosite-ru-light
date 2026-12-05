# Isolated Russian Trusted Root CA in uTLS probe

The probe verifies each HTTPS hop against system roots first. Only an
x509.UnknownAuthorityError permits a second full server-auth chain verification
against the pinned Ministry root. Hostname, validity, signatures and EKU
remain mandatory; HTTP is never sent after an invalid TLS handshake. Peer
intermediates are untrusted chain builders, not trust anchors. No OS trust store
or routing rule is changed.

Root: Russian Trusted Root CA (RSA, valid until 2032-02-27).
Official distribution: https://gu-st.ru/content/lending/russian_trusted_root_ca_pem.crt
PEM mirror: https://github.com/koenrh/russian-trusted-root-ca/blob/main/root-ca_rsa-2022.pem
Independently published DER SHA-256:
https://ct.tlscc.ru/?id=1&opt=nometadata
https://pasw.ru/en/russian-trusted-ca/

Pinned DER fingerprint: d26d2d0231b7c39f92cc738512ba54103519e4405d68b5bd703e9788ca8ecf31

The official endpoint was unavailable from the editing environment; the embedded
mirror must match the pin at startup and in Go tests. No intermediate is embedded:
the peer must supply a complete chain to the pinned anchor. Trust in this CA is
limited to the probe process, not the operating system; it is not a
domain-name ownership signal or a substitute for independent routing evidence.
Archived receipts without the trust-store field remain readable. Fresh receipts
from the new plan require the per-hop label for every verified hop.

The read-only PR pilot uses the existing pre/post five-canary gate and two
distinct verified RU ASNs for exactly online-service-account.com, nspk.com and
ok.games. A real negative outcome must be reported as observed, not hardcoded.
