---
mpp: patch
---

Fixed charge verification comparing a Challenge's hex `currency` and `recipient` with the route's case-sensitively: EVM addresses that differ only in case now match, as mppx does. Other values still compare as given.
