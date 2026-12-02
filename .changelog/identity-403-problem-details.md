---
mpp: patch
---

Changed `IdentityRejection::into_response` to answer a 403 identity rejection with an `application/problem+json` Problem Details body of type `https://paymentauth.org/problems/access-denied` (exported as `identity::ACCESS_DENIED_TYPE`) whose `detail` is the reason followed by "No payment was settled.", as mppx does. 401 and 503 rejections still answer with the reason as plain text. A verifier's `Content-Length` header is dropped from the rejection response, since the library builds its body.
