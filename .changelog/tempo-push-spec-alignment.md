---
mpp: patch
---

Aligned Tempo charge push payments (hash Credentials) with the spec, as mppx does: the server rejects them when the signed Challenge sets `methodDetails.memo`, requires the attribution memo on the primary transfer, and skips other Challenges' transfers in a batched transaction instead of rejecting it, counting a plain split only when the transaction pays no other Challenge. Challenges that set `methodDetails.memo` now always offer `pull` and drop `push` unless they accept Zones. The client pays them by pull or from a Zone, and skips offers it could only pay with a hash.
