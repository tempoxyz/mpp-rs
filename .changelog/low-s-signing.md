---
mpp: patch
---

Fixed TIP-1034 voucher, close authorization and TIP-1166 configurable account approval signing to normalize a signer's high-`s` signature (secp256k1, P256 or WebAuthn) to its low-`s` equivalent, which Tempo accepts, as mppx does.
