---
mpp: patch
---

Bound Tempo charge Credentials to the route's settlement policy when verifying against an expected request, as mppx does: a Credential issued for a fee-sponsored route is rejected by a route that does not sponsor, and `methodDetails.supportedModes` must match. An expected request that leaves `feePayer` or `zones` unset takes the handler's default, and `expected_charge_request` now sets `feePayer: false` for a route that opts out of a sponsoring handler.
