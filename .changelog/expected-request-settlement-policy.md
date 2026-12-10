---
mpp: patch
---

Bound Tempo charge credentials to the route's settlement policy when verifying against an expected request, as mppx does: a credential issued for a fee-sponsored route is rejected by a route that does not sponsor, and `methodDetails.supportedModes` must match.
