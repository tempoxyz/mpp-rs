---
mpp: patch
---

Fixed `LimitedProvider` spending limits to count a Zone withdrawal fee, as mppx does: `max_payment` and `authorize` now check the charge amount plus the fee the Tempo provider quotes, and a withdrawal whose fee rose after it was counted is refused before anything is signed. Added `PaymentProvider::payment_fee`, which reports what paying a Challenge costs on top of its amount (`0` by default).
