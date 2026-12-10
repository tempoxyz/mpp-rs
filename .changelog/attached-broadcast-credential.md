---
mpp: patch
---

Stopped paying a new Challenge when a Tempo charge Credential the caller attached (a push hash or Zone withdrawal) gets a 402; the client returns `PaymentOutcomeUnknown` with its transaction hash instead, as mppx does.
