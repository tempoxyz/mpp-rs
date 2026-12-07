---
mpp: patch
---

Fixed `parse_authorization` to reject a Credential whose `source` is `null`, as mppx does, and `format_www_authenticate` to reject a `description` holding a control character instead of escaping it as `\uXXXX`, as it does for every other parameter.
