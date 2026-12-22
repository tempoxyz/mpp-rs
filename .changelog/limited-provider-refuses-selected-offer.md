---
mpp: patch
---

Fixed `LimitedProvider` paying a later offer when `max_payment` refused the first one: it now selects as the wrapped provider would and refuses that offer, as mppx does.
