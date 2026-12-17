---
mpp: patch
---

Added `StripeProvider::with_spt` for wallets that already hold a Shared Payment Token, and the Stripe provider now rejects an empty SPT, as mppx does.
