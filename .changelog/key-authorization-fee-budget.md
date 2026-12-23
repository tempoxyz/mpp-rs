---
mpp: patch
---

Fixed fee sponsorship refusing transactions that install an access key at ordinary gas prices, as mppx does: the larger default gas allowance for a key install now keeps the default fee budget per unit of gas, unless `max_total_fee` is set.
