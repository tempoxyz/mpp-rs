---
mpp: patch
---

Added recovery for Stripe charges with an unknown outcome, as mppx does: they are answered with a 500 and `Retry-After`, and sending the same Credential again pays for the request once Stripe's PaymentIntent succeeded, sending the `mpp_sdk` metadata the charge was first sent with. Pass a shared store with `StripeChargeMethod::with_store` or `StripeBuilder::store` so a retry can recover on another server instance.
