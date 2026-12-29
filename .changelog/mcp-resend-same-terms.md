---
mpp: patch
---

Fixed `McpClient` resending a Credential when a server offered its Challenge ID again with different payment terms, such as a higher amount. The call now stops with an error and pays nothing more, and `PaymentChallenge::is_same_payment` treats the two spellings of one body digest as the same.
