---
mpp: patch
---

Added `hidden`, `parameters` and `offers` to proxy `RouteDocs`, to leave a route out of `/openapi.json`, emit its OpenAPI parameters, and advertise discovery offers (such as amount-less offers) for a route whose price depends on the request, as mppx does.
