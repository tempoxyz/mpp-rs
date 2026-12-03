---
mpp: patch
---

Changed body digests (`body_digest::compute` and the `digest` of body-bound Challenges) to the RFC 9530 form `sha-256=:<base64>:` the core spec uses, and added `body_digest::normalize`; verification, route binding and Zone withdrawal reuse treat it and the bare `sha-256=<base64>` form as the same digest. Replicas on 0.22.0 or earlier that share the secret key reject body-bound Credentials for Challenges in the new form (older than 0.18.2 in verification, and through 0.22.0 in the Axum extractor's route binding, which compares the digest as written), so don't run them beside this release.
