---
mpp: minor
---

Removed the deprecated APIs and the combined `ChargeMethod::verify` hook, as mppx does: `broadcast` is now required on `ChargeMethod`, and the server calls `validate_for_broadcast` before it for methods whose `supports_validation` returns `true`. Each removed API and its replacement:

| Removed | Use |
| --- | --- |
| `TempoBuilder::currency(currency)` | `TempoBuilder::currencies([currency])` |
| `Mpp::verify_credential`, `Mpp::verify_credential_with_body` | `Mpp::broadcast_credential`, `Mpp::broadcast_credential_with_body` |
| `TempoBuilder::zone_credential_grace`, Tempo `ChargeMethod::with_zone_credential_grace` | `TempoBuilder::credential_grace`, Tempo `ChargeMethod::with_credential_grace` |
| `ChargeMethod::zone_credential_grace` (trait method) | `ChargeMethod::credential_grace` |
| `ChargeMethod::verify` (trait method) and the `broadcast` default that called it | Implement `broadcast`, plus `validate` and `supports_validation` for a check that doesn't move funds. To verify a Credential directly, call `broadcast`, after `validate_for_broadcast` when the method's `supports_validation` returns `true` |
| `ClientEvents::on_credential_created(h)`, `on_payment_response(h)`, `on_payment_failed(h)` | `ClientEvents::on(ClientEventKind::CredentialCreated, h)`, and likewise `PaymentResponse` and `PaymentFailed`. `h` receives the `ClientEvent` |
| `PaymentMiddleware::on_credential_created(h)`, `on_payment_response(h)`, `on_payment_failed(h)` | `PaymentMiddleware::events().on(kind, h)` |
| `Mpp::on_payment_success(h)`, `ServerEvents::on_payment_success(h)` | `on(ServerEventKind::PaymentSuccess, h)`. `h` receives the `ServerEvent` |
