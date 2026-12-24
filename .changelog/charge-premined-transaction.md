---
mpp: patch
---

Fixed Tempo charge servers settling a transaction Credential whose transaction was already onchain before the server broadcast it: it is now refused as replayed unless the server holds its own broadcast record for that transaction and Challenge, as mppx does. A broadcast that fails settlement now leaves that record whenever this server sent the transaction, so its retry still recovers it.
