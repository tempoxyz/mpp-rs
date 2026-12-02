---
mpp: patch
---

Fixed Tempo charges with `methodDetails.feePayer: true` to follow the charge spec: the server rejects hash Credentials for them, and the client refuses, before broadcasting anything, one whose `supportedModes` lists only `push`, so it never pays a sponsored charge with a hash.
