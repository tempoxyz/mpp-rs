---
mpp: patch
---

Fixed `McpClient` resending a Credential when a server offered its Challenge ID again with different payment terms, such as a higher amount. The call now stops with an `InvalidChallenge` error and pays nothing more.
