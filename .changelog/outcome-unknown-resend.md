---
mpp: patch
---

Changed the HTTP payment flow (`Fetch`, `PaymentMiddleware`, `ChargeClient`) to send the same Credential again, unchanged and without asking `challenge.received` handlers or preparing identity proofs, when a server answers it with `payment-outcome-unknown`, which offers no Challenge, as mppx does. From then on only that Credential is sent again, and a request that stops without a settled payment emits `payment.failed` with an unknown-outcome reason carrying that Credential, as does `payment-outcome-unknown` answering the last round, a Credential the caller attached, or a bodiless 402 answering a paid HEAD. A push payment (a Tempo hash or Zone Credential) is never sent again: `payment-outcome-unknown` answering it, including in the last round, fails with `MppError::PaymentOutcomeUnknown` and its transaction hash, as a 402 offering a new Challenge does.
