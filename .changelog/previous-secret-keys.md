---
mpp: patch
---

Added `Mpp::with_previous_secret_keys` and `previous_secret_keys` on the Tempo and Stripe builders, so after a secret key rotation Challenges issued under a previous key still verify until they expire, while new Challenges use the current key, as mppx's `secretKey: [current, ...previous]` does.
