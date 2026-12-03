---
mpp: patch
---

Fixed Tempo charges whose request sets `methodDetails.memo` to follow the charge spec's expected memo, as mppx clients do: the client pays the primary transfer with exactly that memo instead of an attribution memo, and the server accepts it there when the transaction's `validBefore` is no later than the Challenge's `expires`, while still accepting the Challenge's attribution memo from earlier clients. An empty `methodDetails.memo` now counts as no memo everywhere, and one in the MPP attribution memo format is refused.
