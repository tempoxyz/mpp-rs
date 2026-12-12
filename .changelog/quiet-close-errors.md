---
mpp: patch
---

Changed session close rejections to check the on-chain settled amount before the spent amount, and to report a voucher below spent as "close voucher amount is below spent" without the amount.
