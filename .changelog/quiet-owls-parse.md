---
mpp: patch
---

Fixed parsing and challenge IDs to match mppx. `parse_www_authenticate` reads the first `Payment` challenge of a field that lists other schemes first, and credentials with a non-object `payload` or a `null` `expires`, `digest`, `description` or `opaque` echo are rejected. Challenge IDs bind the canonical (JCS) form of the decoded request, so a request encoded with other key order, number spelling or escapes keeps the same ID, as mppx does.
