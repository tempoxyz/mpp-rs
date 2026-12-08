---
mpp: patch
---

Matched mppx: `parse_www_authenticate` and `PaymentProtocol::detect` found a `Payment` challenge listed after other schemes, and credentials with a non-object `payload` or a `null` `expires`, `digest`, `description` or `opaque` echo were rejected. Challenge IDs bound the canonical (JCS) form of the decoded request, so other key order, number spelling or escapes kept the same ID.
