---
mpp: patch
---

Fixed Tempo charge verification accepting a recovered receipt for a sponsored transfer without the Challenge's attribution memo when another submission sent that transaction: such a receipt now needs the attribution memo unless this server sent the transaction for the same Challenge on an earlier attempt.
