---
mpp: patch
---

Fixed the client dropping a session open the server answered with a new Challenge that does not acknowledge the open's amount, as mppx does: the request now fails with `SessionPaymentOutcomeUnknown` and keeps the open for recovery, and a `challenge_received` callback's Credential no longer replaces it. A callback Credential for the open's own channel no longer discards the open, and an open the server acknowledged is kept when a callback Credential pays next. The MCP client keeps an unacknowledged open the same way.
