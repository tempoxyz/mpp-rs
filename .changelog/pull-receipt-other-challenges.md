---
mpp: patch
---

Changed Tempo charge verification of an unsponsored transaction credential to check other challenges' memos in its receipt as push receipts do: a matched transfer without this challenge's memo is rejected when the transaction also pays another challenge.
