---
mpp: patch
---

Added `credential_grace` (`TempoBuilder::credential_grace`, `ChargeMethod::with_credential_grace`), which, as mppx's `credentialGraceMs`, also accepts a late `hash` Credential whose transaction was mined before its Challenge expired; `zone_credential_grace` is now a deprecated alias, and the grace should be enabled only once no earlier release verifies Credentials from the same store. The HTTP client, reqwest middleware and MCP client now fail with `PaymentOutcomeUnknown` carrying the transaction hash, as mppx does, instead of returning a 402 that answers a push or Zone payment with a new Challenge.
