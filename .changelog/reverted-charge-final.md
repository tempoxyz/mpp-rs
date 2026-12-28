---
mpp: patch
---

Fixed the HTTP client paying a new Challenge after the server reports that a charge it sent reverted on chain (`verification-failed` with `details.revertedTransaction`, as mppx's charge server sends it): it now stops and returns that answer. `mcp::error_payment_answer` and `mcp::result_payment_answer` classify that answer as final too when it offers a Challenge other than a session.
