---
mpp: patch
---

Fixed the HTTP payment flow (`Fetch`, `PaymentMiddleware`, `ChargeClient`) paying a new Challenge after a server answered a Credential it sent with `payment-expired`, which could pay twice. As mppx does, it now returns that answer, and sends the same Credential again, unchanged and without asking `challenge.received` handlers, only when the Challenge it selects is the one it pays, for the rest of the request. A problem body it can't read whole within 64 KiB and 2 seconds (the bound mppx puts on a paid retry's error body) is answered the same way, and the caller still gets the whole body, or the error that cut it off.
