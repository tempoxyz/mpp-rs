---
mpp: patch
---

Changed `IdentityRejection::into_response` to answer a 403 identity rejection with an `application/problem+json` Problem Details body of type `https://paymentauth.org/problems/access-denied` (exported as `identity::ACCESS_DENIED_TYPE`), as mppx does. Its `detail` adds "No payment was settled." only for a request-stage rejection; 401 and 503 rejections still answer with the reason as plain text.
