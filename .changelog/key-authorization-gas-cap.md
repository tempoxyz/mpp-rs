---
mpp: patch
---

Fixed the default fee-sponsor gas cap for transactions that install an access key: it is now 2,000,000 gas plus what the node charges to store the key's limits and call scopes, at least 8,000,000 and at most 20,000,000, instead of a fixed 8,000,000 that refused the measured Tempo ID key, as mppx does.
