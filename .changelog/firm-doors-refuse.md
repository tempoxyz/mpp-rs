---
mpp: minor
---

Added `MppError::AccessDenied`, which a `PaymentVerifier` returns to deny access after checking a payment: `PaymentLayer` and `PaymentBodyLayer` answer it with a `403` `access-denied` problem and no Challenge, so clients do not pay again. Exhaustive matches on `MppError` need the new variant.
