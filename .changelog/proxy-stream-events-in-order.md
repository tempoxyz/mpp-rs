---
mpp: patch
---

Fixed `ForwardProxy` answering a paid event stream's payment events without a limit. Each stream now answers them in order before forwarding the frame that carries them, each origin answers one at a time and the proxy at most 16 at once, and dropping the stream cancels its work. A `payment-need-voucher` event asking for no more than the server has accepted no longer signs or sends a voucher.
