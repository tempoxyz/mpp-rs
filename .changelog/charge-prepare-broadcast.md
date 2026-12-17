---
mpp: patch
---

Added `with_prepare_broadcast` and `with_simulate_before_broadcast` to the Tempo `ChargeMethod`, as mppx's `prepareBroadcast` and `simulateBeforeBroadcast`, to receive a `transaction` Credential's exact final bytes before broadcast and to skip pre-broadcast simulations of payer-funded transactions (sponsored transactions always simulate). A reverted receipt now fails with `transaction reverted` and a `RevertedTransactionError` source.
