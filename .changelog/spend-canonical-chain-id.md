---
mpp: patch
---

Fixed `SpendingLimits` reading a respelled `methodDetails.chainId` (such as `4217.0`) as no chain: the requirement is now read from the request's JCS form, as the Tempo provider decodes it, so the chain's limit applies.
