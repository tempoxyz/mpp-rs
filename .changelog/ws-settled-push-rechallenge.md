---
alloy-transport-mpp: patch
---

Fixed `MppWsConnect` paying a new Challenge that arrived before any Data, `needVoucher` frame or Receipt answered a Tempo push (`hash`) or Zone payment: it now ends the connection with `PaymentOutcomeUnknown` carrying the transaction hash instead of paying again, as mppx's HTTP client does for a `402` after a push payment. A Challenge that arrives after the server served the payment is still paid.
