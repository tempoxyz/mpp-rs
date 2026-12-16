---
mpp: patch
---

Added `AtomicStore`, with `update` returning a `Change` (`Noop`, `Set` or `Delete`), and the `store::try_claim` and `store::release_claim` replay helpers, as mppx's store interface has. `MemoryStore`, `FileStore` and `SqlStore` implement it, and `FileStore` now honors `put_with_ttl` and `put_if_absent_with_ttl` expiries.
