---
mpp: patch
---

Fixed Tempo charges whose request sets `methodDetails.memo`: the client pays the primary transfer with exactly that memo instead of an attribution memo, as mppx clients do, and the server matches such pull transactions as the mppx server does. Servers now refuse to issue a server-memo charge unless it is fee-sponsored, has no body digest and sets a 32-byte memo, and an empty memo counts as a server memo everywhere.
