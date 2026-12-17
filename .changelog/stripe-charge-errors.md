---
mpp: patch
---

Changed Stripe charge failures to report a `StripeChargeError` source with a stable `stripe.*` code and whether Stripe may have charged, and to answer refusals with a fixed detail instead of Stripe's message, as mppx does. A charge that may have gone through is now answered as an internal error instead of a fresh Challenge, so the client does not pay again.
