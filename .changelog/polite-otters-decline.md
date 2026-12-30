---
mpp: minor
---

Added an optional async `with_on_challenge` callback to `ClientEvents` (for `Fetch` and `PaymentMiddleware`), `ChargeClient` and `McpClient` that can decline a selected Challenge before anything is paid, as mppx's `onChallenge` does: HTTP clients then return the server's `402` response and MCP clients fail with the new `MppError::PaymentDeclined`. A callback error fails with the new `MppError::OnChallengeFailed`; exhaustive matches on `MppError` need both variants.
