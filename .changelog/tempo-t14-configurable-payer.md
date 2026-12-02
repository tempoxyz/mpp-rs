---
mpp: patch
---

Made `mpp` build against `tempo-alloy` 1.16 (Tempo T14) as well as 1.11. On 1.16, a configurable account signature, including one nested in a Keychain envelope, does not authenticate a session open's credential source or a zero-amount proof.
