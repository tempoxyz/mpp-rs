---
mpp: patch
---

Changed servers to answer a Tempo charge whose broadcast outcome is unknown with a 402 `payment-outcome-unknown` problem and no Challenge instead of a 500 `internal-payment-error`, as mppx does, so a client sends the same Credential again rather than paying twice; Tower layers without problem details keep the bodiless 500. Added `ErrorCode::PaymentOutcomeUnknown` and `VerificationError::payment_outcome_unknown`, which convert to `MppError::PaymentOutcomeUnknown`, and MCP's `payment_required_error_with_problem` offers no Challenge with that problem.
