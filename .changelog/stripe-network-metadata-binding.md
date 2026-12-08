---
mpp: patch
---

Fixed Stripe charge verification to reject a Credential whose Challenge was issued for a different Business Network (`networkId`) or with different `metadata` than the route's current request, as mppx does.
