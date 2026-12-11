---
mpp: patch
---

Changed the Tempo client to spend and pay gas in OUSD first: autoswap now tries OUSD, USDC.e, then pathUSD, and OUSD can pay transaction fees. The default fee-payer fee-token allowlist is now OUSD, the network's default currency, then pathUSD.
