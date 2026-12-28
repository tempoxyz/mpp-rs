---
mpp: patch
---

Fixed the HTTP client paying a new Challenge on the same method after the server reports that a charge it sent reverted on chain (`verification-failed` with `details.revertedTransaction`, as mppx's charge server sends it): offers on that method are no longer paid for the request, and it stops with that answer unless an offer on another method can be paid. `mcp::error_payment_answer` and `mcp::result_payment_answer` classify that answer as final when it offers a Challenge other than a session.
