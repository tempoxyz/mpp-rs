---
mpp: patch
---

Added `TempoBuilder::credential_grace` and `ChargeMethod::with_credential_grace` (and `ChargeMethod::credential_grace` on the charge method trait), which also accept a `hash` Credential presented after its Challenge expires when its transaction was mined before the expiry, for Challenges issued by this release, as mppx's `credentialGraceMs` does; `zone_credential_grace` and `with_zone_credential_grace` are now deprecated aliases. A late `hash` Credential whose transaction hash is already used is refused before reading the chain. The HTTP client, reqwest middleware and MCP client no longer return the 402 that answers a push (`hash`) or Zone (`zone`) payment with a new Challenge: they fail with `PaymentOutcomeUnknown` carrying the transaction hash instead, as mppx does; a 402 without a new Challenge is returned as before.
