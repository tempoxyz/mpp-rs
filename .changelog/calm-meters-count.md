---
mpp: minor
---

Added `McpClient::with_max_payments` and `with_max_resends`, and `call_tool_with_limits` to override them for one call, limiting how many new Credentials an MCP tool call may create and how often it may send one again, as mppx's `maxPayments` and `maxResends` do. A call over a limit fails with the new `MppError::PaymentLimitExceeded`, and `PaymentAnswer` gains `CredentialFailed`, so exhaustive matches on either need updating.
