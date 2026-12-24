---
mpp: patch
---

Changed the HTTP payment flow (`Fetch`, `PaymentMiddleware`, `ChargeClient`) to send the same Credential again, unchanged, when a server answers it with `payment-outcome-unknown`, and to report it through `payment.failed` with an unknown-outcome reason when the request stops without a settled payment, as mppx does. A push payment (a Tempo hash or Zone Credential) is never sent again and fails with `MppError::PaymentOutcomeUnknown` and its transaction hash, and `McpClient` treats `payment-outcome-unknown` as final without paying again.
