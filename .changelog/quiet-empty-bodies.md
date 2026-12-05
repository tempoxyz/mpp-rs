---
mpp: patch
---

Changed `MppChargeWithBody` and `PaymentBodyLayer` to bind no digest to a request without a body, as mppx's `digest` route option does: such a request gets the route's unbound Challenge and is verified without a body.
