---
mpp: patch
---

Changed Tempo fee-token resolution to prefer a token whose balance could not be read over one known to be too low for gas, and over a pathUSD fallback whose balance was read as zero.
