---
mpp: patch
---

Added `client::spend`: `SpendingLimits` (`max_payment` per asset and an `authorize` hook) and `LimitedProvider`, which checks them before any wrapped provider pays, so client limits hold whatever the payment method, as mppx's `maxPayment` and `authorize` options do. With limits set, it offers and selects only `charge` Challenges the limits allow, refuses session vouchers, and runs `authorize` once per payment.
