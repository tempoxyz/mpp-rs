---
mpp: patch
---

Fixed proxy route matching to compare percent-decoded path segments, so an encoded path picks the same route, and price, as the upstream that decodes it. A path with a malformed escape or an encoded `/` now matches no route.
