---
mpp: patch
---

Added the server's problem `detail` to the `SessionPaymentOutcomeUnknown` error the HTTP client returns when a 402 does not acknowledge a channel open, so it may show why the server refused it. The client stripped the detail of escape sequences and control characters, kept it on one line and cut it to 200 characters.
