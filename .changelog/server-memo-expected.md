---
mpp: minor
---

Changed the Tempo client to pay a charge's 32-byte `methodDetails.memo` on the primary transfer in place of the attribution memo, as mppx clients do, so such routes need a server on this release (older servers reject the payment). Servers kept accepting older clients' attribution-memo payments, matched these payments as the mppx server does, and refused to issue a server-memo charge unless it is fee-sponsored, has no body digest and sets a 32-byte memo.
