---
mpp: patch
---

Changed the Stripe charge server to reject a Credential whose PaymentIntent is still being processed or was already answered for the same idempotency key (a Stripe idempotency conflict or replayed error) with an `invalid-challenge` problem instead of `verification-failed`, so clients stop retrying it, as mppx does.
