---
mpp: patch
---

Fixed a session server's cooperative close to pay its fee in a stablecoin the close signer holds, including for MACH channels, whose token cannot pay fees, as mppx does. The chain still picks the token when none covers the fee.
