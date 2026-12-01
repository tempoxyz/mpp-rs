---
mpp: patch
---

Aligned Tempo charge push payments (hash Credentials) with the spec, as mppx does: the server rejects them when the signed Challenge sets `methodDetails.memo`, requires the attribution memo on the primary transfer, and skips other Challenges' transfers in a batched transaction instead of rejecting it, counting a plain split only when the transaction pays no other Challenge. Challenges that set `methodDetails.memo` now advertise `supportedModes` without `push` unless they accept Zones, and the client pays them by pull or from a Zone, skipping offers it could only pay with a hash.
