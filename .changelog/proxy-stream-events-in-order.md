---
mpp: patch
---

Fixed `ForwardProxy` answering a paid event stream's payment events without a limit; it now answers them in order before forwarding the frame that carries them. A `payment-need-voucher` event the server has already covered no longer sends a voucher.
