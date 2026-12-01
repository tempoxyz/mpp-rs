---
mpp: patch
---

Fixed the Tempo charge client paying a challenge whose request sets `methodDetails.memo` from a Zone. A Zone withdrawal is a push payment, so such a challenge is now paid by pull or refused before anything is sent, as mppx does. A challenge that lists no payment mode now fails with "challenge supports no payment mode", as in mppx.
