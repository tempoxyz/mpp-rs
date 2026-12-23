---
mpp: patch
---

Fixed the client paying a Challenge whose `digest` binds a different request body, as mppx does: such offers are skipped, and a request whose every offer binds another body fails with `InvalidChallenge` before anything is signed.
