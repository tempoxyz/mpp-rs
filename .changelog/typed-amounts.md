---
mpp: patch
---

Added `Amount`, an atomic-unit amount parsed once from the wire string into a 256-bit integer, with explicit floor conversion to other decimals, and used it for Tempo and Stripe charge amounts and client spending limits. Added `TempoProvider::with_max_charge` and `TempoSessionProvider::with_max_unit_amount`, which take an `Amount`; `with_max_amount`, `parse_units` and `parse_dollar_amount` are deprecated.
