---
mpp: minor
---

Added `Retry-After` support for temporary payment failures, as mppx does: `MppError::with_retry_after` and `VerificationError::with_retry_after` set a delay that the HTTP transport, Axum and Tower layers send as a `Retry-After` header (never a problem details member). This adds the `MppError::RetryAfter` variant and a `retry_after` field to `PaymentErrorDetails` and `VerificationError`, which breaks exhaustive matches and struct literals.
