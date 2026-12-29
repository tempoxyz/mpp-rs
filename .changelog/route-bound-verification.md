---
mpp: patch
---

Added `ChargeRoute`, `Mpp::charge_route`, `Mpp::stripe_charge_route` and `Mpp::verify_route`, which compare a Credential with the route's own request in one place before the method runs, and the method now settles the route's request instead of the Credential's echo. Deprecated `verify_charge`, `verify_charge_with_options`, `stripe_verify_charge` and `stripe_verify_charge_with_options` in favor of them.
