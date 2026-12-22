---
mpp: patch
---

Added stable codes to errors that are not payment problems, as mppx does: `MppError::code` returns `broadcast_outcome_unknown` for `PaymentOutcomeUnknown`, `tempo.zone_settlement_pending` for `ZoneSettlementPending`, `legacy_unicode_escaped_challenge` for a legacy-escaped challenge and `tempo.spending_limit_exceeded` for a Tempo spending limit; `PaymentSimulationError::code` and `TempoClientError::code` return theirs, and `error::code` finds them in a source chain.
