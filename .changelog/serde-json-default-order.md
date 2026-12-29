---
mpp: patch
---

Fixed the crate enabling serde_json's `preserve_order` feature, which changed how every `serde_json::Value` in a downstream build serialized. JSON the SDK builds from a `Value`, such as Credential payloads, Receipt extension fields and proxy discovery documents, now lists object members sorted by name with Challenge IDs unchanged, and `MemoryStore` and `SqlStore` refuse a value they could not read back, as `FileStore` does.
