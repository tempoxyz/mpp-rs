---
mpp: patch
---

Changed `WWW-Authenticate` parsing to accept only SP and HTAB as whitespace in a `Payment` Challenge, as mppx does: CR, LF or form feed between auth-params, around `=`, or between the list comma and the `Payment` scheme now rejects the Challenge instead of being skipped as a separator.
