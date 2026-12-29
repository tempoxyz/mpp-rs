---
mpp: patch
---

Changed the client payment helpers (`send_with_payment`, `PaymentMiddleware` and the alloy transport) to send the provider's `Accept-Payment` preferences (such as `tempo/charge` for `TempoProvider`) when a request sets none, as mppx does outside a browser. `AcceptPaymentPolicy::Always` is now the default; a request's own `Accept-Payment` header still wins, and `AcceptPaymentPolicy::Explicit` keeps the previous behavior.
