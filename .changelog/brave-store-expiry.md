---
mpp: patch
---

Added `Store::put_with_ttl`, which writes a value that reads as missing once its TTL passes, as mppx's `Store.put` with `ttlMs`. `MemoryStore` and `SqlStore` honor the expiry (`SqlStore` in its `expires` column); stores without TTL support keep the value permanently.
