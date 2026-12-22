---
mpp: patch
---

Changed `SpendingLimits` to refuse a charge whose `methodDetails` is neither an object nor `null`, which the payment method could otherwise read differently from the checked requirement.
