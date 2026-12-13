---
mpp: patch
---

Fixed `parse_www_authenticate` and `parse_www_authenticate_all` finding a `Payment` scheme inside a quoted-string that starts outside an auth-param value, such as after a stray leading quote; mppx skips that text as quoted, as the other SDKs do.
