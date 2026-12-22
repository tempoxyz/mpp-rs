---
mpp: minor
---

Added `livemode` to Stripe charge Challenges (`methodDetails.livemode`), set with `StripeBuilder::livemode` or `ChargeMethod::with_livemode`, and `StripeProvider::with_livemode` on the client, which refuses a Challenge for the other mode before calling `create_token`, as mppx does. `StripeMethodDetails` and `CreateTokenParams` gain a public `livemode` field, so struct literals of either must now set it (`None` when unknown).
