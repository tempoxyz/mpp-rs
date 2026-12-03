---
mpp: patch
alloy-transport-mpp: patch
---

Added HTTPS-only mode, as mppx 0.22.4 does: with `MPP_REQUIRE_HTTPS=1` (or `Mpp::with_require_https(true)`), the Axum extractors and Tower layers answer a request that did not arrive over HTTPS (by `X-Forwarded-Proto` when set, or the `mpp::https::Tls` request extension a server terminating TLS itself inserts) with `400` `bad-request` and no Challenge, and clients (or `PaymentMiddleware::with_require_https(true)` `MppApplicationWsConnect::with_require_https(true)` and `MppWsConnect::with_require_https(true)`) refuse to pay a `402` from a plain `http:` or `ws:` URL. Loopback hosts stay allowed, unless an environment HTTP proxy would carry the request.
