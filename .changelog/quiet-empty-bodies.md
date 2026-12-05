---
mpp: patch
---

Changed `MppChargeWithBody` and `PaymentBodyLayer` to bind no digest to a request without a body, as mppx's `digest` route option does. A Credential on such a request that echoes a digest is checked against the empty body, as mppx does.
