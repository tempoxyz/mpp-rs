---
mpp: patch
---

Added the server's problem `detail` to the `SessionPaymentOutcomeUnknown` error the HTTP client returns when a 402 does not acknowledge a channel open, so it may show why the server refused it.
