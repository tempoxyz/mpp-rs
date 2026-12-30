---
mpp: minor
---

Removed `McpPaymentErrorData::retry_after`: MCP payment errors no longer carry `data.retryAfter`, which mppx does not send or read. The MCP client now treats a `verification-failed` answer as a failed Credential whether or not it carries `retryAfter`, as mppx does. Struct literals that set `retry_after` need updating.
