---
mpp: patch
---

Fixed session opens refusing a credential source when a configurable account (Tempo ID) signs the transaction or authorizes the access key that signs it: the payer is now authenticated once the owner approvals match its on-chain config commitment. A failed commitment read is retryable; post-quantum (SLH-DSA, ML-DSA) signatures still cannot authenticate a source, as in mppx.
