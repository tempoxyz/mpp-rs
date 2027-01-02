---
mpp: patch
---

Kept a Stripe charge pending, without asking Stripe, when its stored record holds a `stripeAccount` that isn't a string, as mppx does. A charge record whose deadline passed before its write finished no longer reserves the charge.
