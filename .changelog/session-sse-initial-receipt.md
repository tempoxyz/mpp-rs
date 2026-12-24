---
mpp: patch
---

Added `server::sse::sse_receipt_headers`, which returns the SSE headers with `Payment-Receipt` and a private `Cache-Control`, so a streamed session response carries its receipt in its initial headers as well as its final `payment-receipt` event, as mppx does. The SSE session example uses it.
