---
mpp: patch
---

Added a stable `code` to payment problems, as mppx does: `MppError::code` and `CredentialError::code` return it (`verification_failed`, `session.insufficient_balance`, `credential_replayed`), and servers send it as the Problem Details `code` member. Added `PaymentErrorDetails::code` and `with_code`, `error::code_from_problem_type`, and `error::code` to read the code from an error's source chain instead of matching messages.
