---
mpp: patch
---

Fixed Stripe charge verification to reject any replayed PaymentIntent (`Idempotent-Replayed: true`) as a replayed credential, whatever its status, as mppx does. A replayed PaymentIntent that was still `processing` or needed action previously failed with a status error instead.
