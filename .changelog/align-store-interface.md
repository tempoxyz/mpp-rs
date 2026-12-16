---
mpp: minor
---

Changed the store interface to match mppx's: `Store::put` now takes `PutOptions` with an optional `ttl` (mppx's `ttlMs`), conflicted updates fail with the new `StoreError::UpdateConflict`, and `StoreError` is `#[non_exhaustive]`. Added `AtomicStore` with `update` and `Change`, and the `store::try_claim`/`store::release_claim` replay helpers; `Store::put_with_ttl` is deprecated, and `SqlStore` stores TTL values as mppx's `mppx:expiring` record, as mppx does, while `FileStore` writes that record's expiry as a header before the value.
