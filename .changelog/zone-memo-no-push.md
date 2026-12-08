---
mpp: patch
---

The Tempo charge client no longer pays a Challenge whose request sets `methodDetails.memo` from a Zone: it pays by pull or refuses before sending anything, as mppx does. A Challenge that lists no payment mode now fails with "challenge supports no payment mode".
