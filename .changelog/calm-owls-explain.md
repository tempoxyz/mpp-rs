---
mpp: patch
---

Fixed the error for a `402` the client can't pay to name each declined Challenge and why, such as a currency outside `with_currencies` or an amount over `with_max_amount`, as pympp does. Added `PaymentProvider::rejection_reason`, which providers implement to give that reason.
