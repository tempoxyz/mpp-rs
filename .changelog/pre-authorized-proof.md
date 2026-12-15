---
mpp: patch
---

Fixed Tempo charge verification rejecting zero-amount proofs signed by an access key the chain has not registered yet. A TIP-1165 pre-authorized proof signature now verifies through the key authorization it carries, as mppx does.
