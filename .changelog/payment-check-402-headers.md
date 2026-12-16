---
mpp: patch
---

Added optional `response_headers` and `challenge` hooks to identity `PaymentCheck`, as mppx does: the Axum extractors add the headers `challenge` returns for the 402's Payment Challenges to every 402 of the route, even without identity requirements, and refuse a header the check does not list in `response_headers`.
