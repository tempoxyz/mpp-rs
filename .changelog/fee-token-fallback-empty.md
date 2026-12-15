---
mpp: patch
---

Changed Tempo fee-token resolution to skip a pathUSD fallback whose balance was read as zero when nothing is funded, picking the first token whose balance could not be read instead.
