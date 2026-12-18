---
mpp: minor
---

Updated `tempo-alloy` to 1.17, which reads the configurable-account key authorizations Tempo ID issues, and re-exported it as `mpp::tempo_alloy`, so you can build a `TempoAccountsWallet` for `TempoAccountsProvider` with the version mpp uses. The `tempo` feature now needs Rust 1.100, which tempo-alloy 1.17 requires.
