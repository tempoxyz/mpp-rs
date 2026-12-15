---
mpp: patch
---

Added `PaymentChallenge::is_same_payment`, which says whether a freshly issued Challenge asks for the payment a payer approved, ignoring the `id`, `expires`, issuance-only `opaque` metadata (such as `_mpp_nonce`) and Tempo session snapshots, as mppx's `Challenge.isSamePayment` does.
