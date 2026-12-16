---
mpp: patch
---

Session clients now answer a refreshed voucher or close Challenge in the channel's own currency, and recover a WebSocket session from the Challenge whose snapshot is that channel's, instead of the server's first session offer, as mppx does.
