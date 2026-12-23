---
mpp: patch
---

Fixed the Tempo charge client accepting a charge whose currency is not a TIP-20 token address, as mppx does: such an offer is skipped when choosing a Challenge and paying it fails with `InvalidChallenge` before any RPC call.
