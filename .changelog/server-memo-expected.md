---
mpp: patch
---

Fixed Tempo charges whose request sets `methodDetails.memo` to follow the charge spec's expected memo, as mppx does: the client pays the primary transfer with exactly that memo instead of an attribution memo, and the server requires it there and no longer requires attribution for such a request.
