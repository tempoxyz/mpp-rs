---
mpp: patch
---

Changed Tempo charge verification of an unsponsored transaction Credential to check other Challenges' memos as a hash Credential is checked: a matched transfer without this Challenge's memo is rejected before broadcasting when the transaction also pays another Challenge, and for both a transfer of zero no longer counts as paying one. Fixed split matching for such a Credential to take the transfer carrying this Challenge's memo regardless of transfer order.
