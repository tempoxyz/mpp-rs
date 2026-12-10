---
alloy-transport-mpp: patch
---

Bounded the first WebSocket Credential write by the Receipt deadline. A server that stops reading can no longer block that write, and keep the payment (and any lease its provider holds) pending, past the deadline; the payment is abandoned when the deadline fires, as already happened for later writes. The server's window to answer still starts once the Credential is sent.
