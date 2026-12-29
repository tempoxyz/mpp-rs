---
mpp: minor
---

Added `ReplayLedger`, one server-side ledger of replay claims with an owner, an expiry, `commit`, `release` and an unknown-outcome state that keeps a claim for recovery, and routed Tempo transaction hash, Zone withdrawal, submission and proof claims and Stripe charge records through it, keeping their stored key formats. Breaking: the Tempo and Stripe charge methods, `TempoBuilder` and `StripeBuilder` no longer fall back to an in-memory replay store. Charges refuse to issue or verify until you call `store(...)`, `with_store(...)`, `memory_store()` or `with_memory_store()` (Tempo also accepts `without_store()`). Removed the separate default store for HMAC-authenticated proofs.
