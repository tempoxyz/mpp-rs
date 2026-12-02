---
mpp: patch
---

Changed body digests (`body_digest::compute` and the `digest` of body-bound Challenges) to the RFC 9530 form `sha-256=:<base64>:` the core spec uses, and added `body_digest::normalize`; verification, route binding and Zone withdrawal reuse treat it and the bare `sha-256=<base64>` form as the same digest. Servers older than 0.18.2 that share the secret key reject Challenges in the new form, so upgrade every replica to 0.18.2 or later first.
