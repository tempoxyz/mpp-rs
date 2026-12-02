---
mpp: patch
---

Added `client::spend`: `SpendingLimits` (`max_payment` per asset and an `authorize` hook) and `LimitedProvider`, which checks them before any wrapped provider pays, so client limits hold whatever the payment method, as mppx's `maxPayment` and `authorize` options do. Limits read only the Challenge's request, never its description, and refuse intents other than `charge`.
