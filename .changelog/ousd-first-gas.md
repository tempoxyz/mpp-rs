---
mpp: patch
---

Changed the Tempo client and fee payer to spend and pay gas in OUSD first, as mppx does: autoswap tries OUSD, USDC.e, then pathUSD, and the default fee tokens are OUSD, the network's default currency, then pathUSD. Gas is paid in the first of these whose balance covers the gas budget (pathUSD when no balance is known), and an unsponsored charge uses the payer's fee-token preference, else its currency unless that balance cannot cover the charge plus gas.
