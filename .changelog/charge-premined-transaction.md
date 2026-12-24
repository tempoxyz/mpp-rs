---
mpp: patch
---

Fixed Tempo charge servers settling a transaction Credential whose transaction was already onchain before the server broadcast it: it is now refused as replayed unless the server holds its own broadcast record for that transaction and Challenge, as mppx does, and then settles from the transaction receipt it found, without simulating or sending the transaction again. The server now writes that record before every broadcast and sends nothing when it cannot read or write it, so a retry of a transaction it sent still recovers it. A send the node refused, a duplicate of another submission and a reverted transaction remove the record.
