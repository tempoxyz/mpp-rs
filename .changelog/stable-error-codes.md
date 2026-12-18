---
mpp: minor
---

Added a stable `code` to payment problems, as mppx does: `MppError::code` and `CredentialError::code` return it (`verification_failed`, `session.insufficient_balance`, `credential_replayed`), servers send it as the Problem Details `code` member, and `error::code` reads it from an error's source chain instead of matching messages. Added `PaymentErrorDetails::code`, `with_code` and `error::code_from_problem_type`; code that builds `PaymentErrorDetails` with a struct literal must now set `code`.
