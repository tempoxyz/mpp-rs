---
mpp: patch
---

Fixed `SpendingLimits` applying the method's limit instead of the chain's limit to a charge that spells `methodDetails.chainId` as a decimal (such as `4217.0`): it now gets the chain's limit, as mppx does.
