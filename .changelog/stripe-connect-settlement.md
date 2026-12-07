---
mpp: patch
---

Added Stripe Connect settlement to the Stripe charge method: `stripe(...).connect(...)` or `connect_resolver(...)` applies an account context, application fee, business of record, destination transfer and transfer group to each PaymentIntent, validated against its amount before Stripe is called, as mppx does.
