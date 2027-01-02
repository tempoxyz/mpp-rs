---
mpp: patch
---

Fixed Tempo charge validation of a retried transaction that already landed: a receipt without a status is now a retryable error instead of a revert, and, as in mppx, a replay claim that can't be read fails validation instead of passing it.
