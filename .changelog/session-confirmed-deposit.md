---
mpp: patch
---

Fixed the Tempo session client's `needVoucher` handling to raise its stored channel deposit only to what the chain confirms when the server reports a larger deposit, and to check the request against `max_deposit` and the active session before reading or storing anything the server reports.
