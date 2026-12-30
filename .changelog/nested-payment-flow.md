---
mpp: patch
---

Fixed nested payment flows paying outside the outer flow's provider and limits: a payment flow now refuses a request it could pay while the send of another flow that could pay it is in progress, such as a second `PaymentMiddleware` in the same chain, before anything is sent. Pay a separate request from such code in a task spawned with `tokio::spawn`.
