---
mpp: minor
---

`tempo_id::server::create` now returns a `Result` and requires an API-specific `audience`, refusing none, Tempo ID's origin or its userinfo endpoint, as mppx does. The proxy no longer matches a path segment that still holds a percent escape once decoded, such as `%2573`.
