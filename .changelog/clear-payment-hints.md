---
mpp: patch
---

Added prices, payment methods and retry instructions to HTTP 402 problem hints, covering every offered Challenge, as mppx does. Other 402 problems without a hint now say how to recover without paying twice, and the malformed-Credential message no longer doubles its final period.
