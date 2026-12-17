---
mpp: minor
---

Breaking: `Store` now has only mppx's methods, `get`, `put` (with an optional TTL in `PutOptions`) and `delete`; atomic operations are on `AtomicStore`, as in mppx. Removed, with their replacements:

- `Store::put_if_absent`, `Store::put_if_absent_with_ttl`: use `store::try_claim` (with an expiry, and an owner to release with `store::release_claim`) for replay keys, or `AtomicStoreExt::update` otherwise.
- `Store::compare_exchange`: use `AtomicStoreExt::update` with `Change::set`, `Change::delete` or `Change::noop`.
- `Store::put_with_ttl`: use `Store::put` with `PutOptions::with_ttl`.

Custom stores implement `AtomicStore::update_raw` instead. `ChargeMethod::with_store`, `TempoBuilder::store`, `ChannelStoreAdapter::new` and the Tempo ID issuer and server stores now take `Arc<dyn AtomicStore>`; `ChannelStoreAdapter` now works on `FileStore`. Charge replay protection claims keys with `try_claim`, as mppx's charge server does, and keys that earlier versions recorded with `put_if_absent` stay claimed (until their expiry, or forever without one).
