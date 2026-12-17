---
mpp: patch
---

Fixed the client paying a new Challenge when a `402` answered a `HEAD` request that carried a Credential, as mppx does: that `402` has no body to say the Credential was a replay, so it is returned unless it offers the same Challenge again, which gets the same Credential resent.
