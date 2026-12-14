---
mpp: patch
---

Serialized background session top-ups through the channel store and checked the reserve again before funding, so concurrent clients sharing a store fund a channel once.
