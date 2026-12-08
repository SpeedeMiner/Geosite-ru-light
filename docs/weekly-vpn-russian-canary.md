# Russian canary and post-canary admission

> **Действующий порог и исторические измерения.** Пять controls и 3/5 pre/post остаются актуальными; P0 дополнительно ограничивает каждый батч 6 real attempts, 10 combined ASN skips и pool <=16. См. [действующий VPN contract](weekly-vpn-review.md) и [budget](../tools/weekly_vpn_budget.py). ASN из пилота — наблюдения, не постоянные свойства.


Fixed controls: www.cbr.ru, www.rambler.ru, lenta.ru, www.interfax.ru,
www.nalog.gov.ru. Run 47548223169 observed 5/5 twice on AS12389 and AS41344,
0/5 twice on AS6856 (diagnostic samples, not admission receipts).
Rambler and Lenta share observed destination AS24638: its failure leaves
three other independent observed networks; success only on AS24638 gives
2/5 and is rejected. Destination routing may change over time. Only explicitly listed
same-site canonical aliases may be followed. Each control must have strict
verified TLS, trust-store provenance, contentful HTTP 200 and no blocker or
parking markers. The threshold is 3/5 before AND after a measured batch.

The pinned upstream transport increments its successful-exit quota before
calling test_target. Its original file hashes are verified by the pinned
research adapter. The local fail-closed admission hook inserts one callback
after corroborated exit metadata but before the quota increment, bounded by
the existing attempt/run deadline with four seconds reserved for the cached
target callback. Rejected post-canary attempts consume attempt budget, not
the two-exit quota, and their observations never reach the output. The local admission gate now rejects excluded or already accepted ASNs/IPs;
no early reservation by the research adapter is installed. A failed pre/post
canary leaves both unreserved, allowing another endpoint in that ASN to be
tried, but two accepted exits must be distinct. No upstream repository edits, no
network isolation changes and no increased attempt or run budgets. A complete
negative batch on two healthy exits remains valid evidence.
