---
mpp: patch
---

Fixed proxy route matching so an encoded path picks the same route, and price, as the form forwarded upstream: `ParsedRoute::upstream_path` now decodes escapes of unreserved characters, literal route segments are compared with that forwarded form, and `:param` segments are checked fully decoded. A path with a malformed escape or an encoded `/` now matches no route.
