---
mpp: patch
---

Changed body digests (`body_digest::compute` and the `digest` of body-bound Challenges) to the RFC 9530 form `sha-256=:<base64>:` the core spec uses. Verification still accepts the bare `sha-256=<base64>` form mppx issues.
