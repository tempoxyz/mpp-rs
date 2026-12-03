---
mpp: patch
---

Fixed Tempo charges whose request sets `methodDetails.memo`: the client pays the primary transfer with exactly that memo instead of an attribution memo, as mppx clients do. The server matches such pull transactions as the mppx server does: an unsponsored transaction still needs the Challenge's attribution memo, and a sponsored one for a Challenge without a body digest needs none but may carry no other Challenge's.
