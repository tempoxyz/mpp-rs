---
mpp: patch
---

Changed the Tempo client to spend and pay gas in OUSD first: autoswap now tries OUSD, USDC.e, then pathUSD, and OUSD can pay transaction fees. The default fee-payer fee-token allowlist is now OUSD, the network's default currency, then pathUSD. A fee payer without a configured fee token pays gas in the first allowed token whose balance covers the transaction's maximum fee, falling back to pathUSD when no balance is known, and an unsponsored OUSD charge pays gas in another supported stablecoin when the OUSD balance cannot cover both the charge and its gas.
