---
mpp: patch
---

Kept unresolved Zone withdrawals pending across retries, including while another request waits or the original Challenge has expired. A new payment to the same merchant may need to wait for reconciliation.

Serialized background top-ups with the channel store lease and rechecked the reserve before funding. Required an explicit proof realm pin for HTTP and non-default ports during session bootstrap.
