---
mpp: patch
---

Added `livemode` to Stripe charge challenges (`methodDetails.livemode`), set with `StripeBuilder::livemode` or `ChargeMethod::with_livemode`, and `StripeProvider::with_livemode` on the client, which refuses a challenge for the other mode before calling `create_token`, as mppx does. `CreateTokenParams` now carries the challenge's `livemode`.
