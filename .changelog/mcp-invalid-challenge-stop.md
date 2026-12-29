---
mpp: minor
---

Fixed `McpClient` paying a new Challenge after a server answered its Credential with `invalid-challenge`, which can mean the first payment settled: the call now ends with an error naming the payment to reconcile. Added `PaymentAnswer::InvalidChallenge`, which `error_payment_answer` and `result_payment_answer` return for that problem.
