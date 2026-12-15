---
mpp: patch
---

Added `FromRef<Mpp>` for `Arc<dyn ChargeChallenger>`, so an Axum router can take an `Mpp` directly with `.with_state(mpp)`. Added `mpp::client::ReceiptExt`, whose `payment_receipt()` parses the `Payment-Receipt` header of a `reqwest::Response`.
