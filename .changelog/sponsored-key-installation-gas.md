---
mpp: patch
---

Fixed Tempo charges and session transactions that install the signing access key declaring a fixed 20,000,000 gas, which fee sponsors refuse: they now estimate the gas the installation needs, and a sponsored charge that installs the key takes its max fee from the node's gas price. The server's fee-sponsor policy now allows up to 8,000,000 gas by default for a transaction that carries a key authorization, as mppx does.
