---
mpp: patch
---

Changed Stripe charge failures to report a `StripeChargeError` as the verification error's source, with a stable code (`stripe.card_declined`, `stripe.amount_too_small`, `stripe.token_rejected`, `stripe.request_rejected`, `stripe.payment_failed`, `stripe.outcome_unknown`), whether Stripe may have charged, and Stripe's own fields for server logs, as mppx does. A refusal is answered with a fixed detail instead of Stripe's message. A request that may have charged (no response, a status other than a 4xx, or a PaymentIntent such as `processing`) is answered as an internal error instead of a fresh Challenge, so the client does not pay again. An idempotency conflict is answered as a replayed Credential.
