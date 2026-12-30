---
mpp: minor
---

Stopped sending `data.retryAfter` in MCP payment errors, which mppx neither sends nor reads: an answer with a retry delay, such as a payment still settling, now offers no Challenge, so no client pays twice. `McpPaymentErrorData::retry_after` is deprecated and only read, from mpp 0.32.0 servers.
