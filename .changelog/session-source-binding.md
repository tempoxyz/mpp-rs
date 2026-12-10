---
mpp: patch
---

Fixed the Tempo session server accepting `voucher`, `topUp` and `close` credentials whose `source` names an account other than the channel's payer, as mppx does for vouchers. `topUp` and `close` now also reject a stored channel from a different chain or escrow contract, as `voucher` already did.
