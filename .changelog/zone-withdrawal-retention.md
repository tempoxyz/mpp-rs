---
mpp: patch
---

Kept unresolved Zone withdrawals pending across retries, so concurrent payments to the same merchant can return `ZoneSettlementPending` until reconciliation. Coordinated background top-ups through the channel store and required an explicit proof realm pin for HTTP and non-default ports during session bootstrap.
