---
mpp: patch
---

Kept unresolved Zone withdrawals pending across retries and added `TempoZone::acknowledge_reconciled_withdrawal` for externally reconciled transactions. Coordinated background top-ups through the channel store and required an explicit proof realm pin for HTTP and non-default ports during session bootstrap.
