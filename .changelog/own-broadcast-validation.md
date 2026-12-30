---
mpp: patch
---

Fixed a Tempo charge Credential sent again after an unknown broadcast outcome being refused as a replay when its transaction had landed since: validation now lets it through and the charge settles from its receipt, as mppx does. A landed transaction that reverted is answered with `verification-failed`.
