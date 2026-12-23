---
mpp: patch
---

Fixed the HTTP payment flow (`Fetch`, `PaymentMiddleware`, `ChargeClient`) paying a new Challenge after a server answered a Credential it sent with `payment-expired`, which could pay twice. As mppx does, it now returns that answer, and sends the same Credential again, unchanged and without asking `challenge.received` handlers, only when the Challenge it selects is the one it pays, for the rest of the request.
