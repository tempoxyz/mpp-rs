---
mpp: minor
---

Changed the client payment helpers (`send_with_payment`, `PaymentMiddleware` and the alloy transport) to send the provider's `Accept-Payment` preferences (such as `tempo/charge` for `TempoProvider`) when a request sets none, as mppx does outside a browser. `AcceptPaymentPolicy::Always` is now the default. A request's own `Accept-Payment` header still wins, but a client-wide default header set with `reqwest::ClientBuilder::default_headers` (including a `q=0` opt-out) is no longer seen and is overridden. Use `AcceptPaymentPolicy::Explicit` to keep the previous behavior of paying only when the request itself sets `Accept-Payment`.
