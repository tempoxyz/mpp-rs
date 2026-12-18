---
mpp: minor
---

Added `tempo_id::server::try_create`, which refuses a config without an API-specific `audience` (none, Tempo ID's origin or its userinfo endpoint), and deprecated `tempo_id::server::create`, which now panics on such a config, as mppx requires the audience. Fixed the proxy matching a path segment that still held a percent escape once decoded, such as `%2573`.
