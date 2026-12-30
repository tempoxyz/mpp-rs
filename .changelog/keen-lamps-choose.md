---
mpp: patch
---

Added `server::accept_payment::negotiate`, which orders Challenges a server built itself by a request's `Accept-Payment` header, as mppx's `AcceptPayment.negotiate` and this crate's `server::compose` do.
