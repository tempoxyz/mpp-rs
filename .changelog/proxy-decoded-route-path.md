---
mpp: patch
---

Fixed proxy route matching to compare percent-decoded path segments, so an encoded path picks the same route, and price, as its plain form, and `ParsedRoute::upstream_path` now decodes escapes of unreserved characters so the upstream receives that plain form. A path with a malformed escape or an encoded `/` now matches no route.
