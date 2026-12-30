---
mpp: minor
---

Stopped sending `data.retryAfter` in MCP payment errors, which mppx neither sends nor reads: a problem with a retry delay, such as a payment still settling, is now sent as `payment-outcome-unknown`, so clients neither pay again nor roll back. `McpPaymentErrorData::retry_after` is deprecated and only read, from mpp 0.32.0 servers.
