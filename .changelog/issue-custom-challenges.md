---
mpp: patch
---

Added `Mpp::issue_challenge` and `Mpp::issue_challenge_with_body`, which give a charge Challenge built for a custom charge method the handler's realm, route `opaque`, a fresh `_mpp_nonce`, its credential `header`, a default expiry, its pinned `chainId` and Zones and an HMAC id (and, with a body, its digest), so every `402` of such a route carries a fresh Challenge, as mppx's `challengeNonce` does. They return an error for a Challenge the handler would not verify.
