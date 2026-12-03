---
mpp: patch
---

Fixed Tempo charges with `methodDetails.feePayer: true` to follow the charge spec: the server rejects hash Credentials for them, read from the verified request or the signed Challenge, and no longer advertises sponsorship on a charge that excludes `pull`. The client refuses, before broadcasting anything, to pay a sponsored push-only charge with a hash, and still pays one by Zone withdrawal.
