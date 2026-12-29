---
mpp: patch
---

Fixed Tempo session Challenges to include `sessionProtocol: "v2"` in `methodDetails` when the escrow is the TIP-20 channel precompile, as mppx does, so clients that only accept v2 sessions can pay them. Challenges for a legacy escrow contract still omit the field, which means v1.
