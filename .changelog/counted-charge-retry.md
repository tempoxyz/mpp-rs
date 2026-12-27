---
mpp: patch
---

Fixed Tempo charge recovery to return `verification-failed` when a hash payment already counted the mined transfer, as mppx does. Ordinary replays still return `invalid-challenge`.
