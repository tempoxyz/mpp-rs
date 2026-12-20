---
mpp: patch
---

Added recovery for Stripe charges with an unknown outcome, as mppx does: they are answered with a 500 and `Retry-After`, and sending the same Credential again pays for the request once Stripe's PaymentIntent succeeded, sending the `mpp_sdk` metadata the charge was first sent with. Added `StripeChargeMethod::with_store` and `StripeBuilder::store` to share charge records across server instances. Stripe requests now time out after 80 seconds, the Stripe SDKs' default, and a create that times out is an unknown outcome.
