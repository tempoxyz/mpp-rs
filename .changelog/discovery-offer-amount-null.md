---
mpp: patch
---

Fixed proxy discovery to publish a route offer without an `amount` as `amount: null`, as mppx does, so a price computed per request still lists every required offer field.
