---
mpp: patch
---

Fixed Tempo charge verification to refuse a credential of any type, including a zero-amount proof, for a request with `splits: []` or more than 10 splits, as mppx does.
