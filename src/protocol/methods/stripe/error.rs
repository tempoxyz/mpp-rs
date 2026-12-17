//! Why a Stripe charge failed, as mppx's `StripeChargeError`.

/// Why a Stripe charge failed, as mppx's `StripeChargeError` codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StripeChargeCode {
    /// The card issuer or Stripe declined the payment method
    /// (`stripe.card_declined`).
    CardDeclined,
    /// The amount is below Stripe's minimum for the payment method
    /// (`stripe.amount_too_small`).
    AmountTooSmall,
    /// Stripe refused the shared payment token: unknown, expired, used,
    /// revoked, or outside its usage limits (`stripe.token_rejected`).
    TokenRejected,
    /// Stripe refused the request for another reason: invalid request,
    /// authentication, permissions or rate limit (`stripe.request_rejected`).
    RequestRejected,
    /// The PaymentIntent ended without a charge (`requires_payment_method`,
    /// `requires_confirmation`, `canceled`) (`stripe.payment_failed`).
    PaymentFailed,
    /// The request may have charged: no response, an HTTP status other than
    /// a 4xx, or a PaymentIntent in any other status, such as `processing`
    /// or `requires_capture` (`stripe.outcome_unknown`).
    OutcomeUnknown,
}

impl StripeChargeCode {
    /// The stable code, such as `stripe.card_declined`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CardDeclined => "stripe.card_declined",
            Self::AmountTooSmall => "stripe.amount_too_small",
            Self::TokenRejected => "stripe.token_rejected",
            Self::RequestRejected => "stripe.request_rejected",
            Self::PaymentFailed => "stripe.payment_failed",
            Self::OutcomeUnknown => "stripe.outcome_unknown",
        }
    }

    /// Fixed, payer-safe reason shown in the problem's detail, as mppx's.
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::CardDeclined => "Stripe declined the payment method",
            Self::AmountTooSmall => {
                "the amount is below the Stripe minimum for this payment method"
            }
            Self::TokenRejected => "Stripe rejected the shared payment token",
            Self::RequestRejected => "Stripe rejected the payment request",
            Self::PaymentFailed => "the Stripe payment did not succeed",
            Self::OutcomeUnknown => "the Stripe payment outcome is unknown",
        }
    }
}

impl std::fmt::Display for StripeChargeCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether a failed Stripe charge may have moved money.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StripeChargeOutcome {
    /// Stripe definitively refused the request, or the PaymentIntent ended
    /// without a charge.
    NotCharged,
    /// The request may have charged; reconcile it before charging again.
    Unknown,
}

/// Stripe's own fields for a failed charge, for server-side logs and
/// support. Never sent to the client.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StripeErrorFields {
    /// Stripe error type, such as `card_error` or `invalid_request_error`.
    pub error_type: Option<String>,
    /// Stripe error code, such as `card_declined` or `amount_too_small`.
    pub code: Option<String>,
    /// Card issuer's decline reason. Don't show it to the payer.
    pub decline_code: Option<String>,
    /// Request parameter the error is about, such as
    /// `shared_payment_granted_token`.
    pub param: Option<String>,
    /// HTTP status of Stripe's response, when there was one.
    pub status_code: Option<u16>,
    /// Stripe request ID, for Stripe support.
    pub request_id: Option<String>,
    /// PaymentIntent the request created or replayed, when known.
    pub payment_intent: Option<String>,
    /// That PaymentIntent's status, when known.
    pub status: Option<String>,
    /// Whether Stripe replayed the stored answer to an earlier request with
    /// the same idempotency key.
    pub replayed: bool,
}

/// A Stripe charge's PaymentIntent was refused or did not succeed, as mppx's
/// `StripeChargeError`.
///
/// [`code`](Self::code) says why and [`outcome`](Self::outcome) whether
/// money may have moved. It is the [`std::error::Error::source`] of the
/// [`VerificationError`](crate::protocol::traits::VerificationError) the
/// charge method returns: a `NotCharged` failure is answered as a 402
/// `verification-failed` problem whose detail is a fixed reason, never
/// Stripe's message or decline code, and an `Unknown` one as a 500
/// `internal-payment-error`, so the client does not pay again.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct StripeChargeError {
    /// Why the charge failed.
    pub code: StripeChargeCode,
    /// Stripe's own fields. Server-side only; never serialized.
    pub stripe: StripeErrorFields,
}

impl StripeChargeError {
    /// A failure with `code` and Stripe's fields.
    pub fn new(code: StripeChargeCode, stripe: StripeErrorFields) -> Self {
        Self { code, stripe }
    }

    /// Whether Stripe may have charged: `Unknown` only for
    /// [`StripeChargeCode::OutcomeUnknown`].
    pub fn outcome(&self) -> StripeChargeOutcome {
        match self.code {
            StripeChargeCode::OutcomeUnknown => StripeChargeOutcome::Unknown,
            _ => StripeChargeOutcome::NotCharged,
        }
    }
}

impl std::fmt::Display for StripeChargeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.code.reason(), self.code)
    }
}

impl std::error::Error for StripeChargeError {}

/// PaymentIntent statuses that hold no charge. Any other status that isn't
/// `succeeded` (`processing`, `requires_capture`, or one this code
/// doesn't know) may still charge.
pub(crate) fn is_not_charged_status(status: &str) -> bool {
    matches!(
        status,
        "canceled" | "requires_confirmation" | "requires_payment_method"
    )
}

/// Classifies a failed PaymentIntent request, as mppx does. Only a 4xx is a
/// definitive refusal, and only when any PaymentIntent it carries holds no
/// charge; without an HTTP status, with any other status, with an
/// `api_error`, or with a PaymentIntent that may still charge, the request
/// may have charged.
///
/// See <https://docs.stripe.com/error-low-level>.
pub(crate) fn classify(stripe: &StripeErrorFields) -> StripeChargeCode {
    let refused = stripe
        .status_code
        .is_some_and(|status| (400..500).contains(&status))
        && stripe.error_type.as_deref() != Some("api_error")
        && stripe.status.as_deref().is_none_or(is_not_charged_status);
    if !refused {
        return StripeChargeCode::OutcomeUnknown;
    }
    if stripe.code.as_deref() == Some("amount_too_small") {
        return StripeChargeCode::AmountTooSmall;
    }
    if stripe.error_type.as_deref() == Some("card_error") {
        return StripeChargeCode::CardDeclined;
    }
    if stripe
        .param
        .as_deref()
        // A metadata key of that name is the merchant's field, not the token.
        .is_some_and(|param| {
            param.contains("shared_payment_granted_token") && !param.starts_with("metadata[")
        })
    {
        return StripeChargeCode::TokenRejected;
    }
    StripeChargeCode::RequestRejected
}

/// Stripe's fields from a REST error body's `error` object.
pub(crate) fn api_error_fields(error: &serde_json::Value) -> StripeErrorFields {
    let string = |value: &serde_json::Value| {
        value
            .as_str()
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    };
    StripeErrorFields {
        error_type: string(&error["type"]),
        code: string(&error["code"]),
        decline_code: string(&error["decline_code"]),
        param: string(&error["param"]),
        payment_intent: string(&error["payment_intent"]["id"]),
        status: string(&error["payment_intent"]["status"]),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(status_code: Option<u16>, error_type: Option<&str>) -> StripeErrorFields {
        StripeErrorFields {
            status_code,
            error_type: error_type.map(str::to_owned),
            ..Default::default()
        }
    }

    #[test]
    fn test_classify_refusals() {
        let card = fields(Some(402), Some("card_error"));
        assert_eq!(classify(&card), StripeChargeCode::CardDeclined);

        let small = StripeErrorFields {
            code: Some("amount_too_small".into()),
            ..fields(Some(400), Some("invalid_request_error"))
        };
        assert_eq!(classify(&small), StripeChargeCode::AmountTooSmall);

        let token = StripeErrorFields {
            param: Some("shared_payment_granted_token".into()),
            ..fields(Some(400), Some("invalid_request_error"))
        };
        assert_eq!(classify(&token), StripeChargeCode::TokenRejected);
        let metadata = StripeErrorFields {
            param: Some("metadata[shared_payment_granted_token]".into()),
            ..fields(Some(400), Some("invalid_request_error"))
        };
        assert_eq!(classify(&metadata), StripeChargeCode::RequestRejected);

        for status in [400, 401, 403, 404, 429] {
            let other = fields(Some(status), Some("invalid_request_error"));
            assert_eq!(classify(&other), StripeChargeCode::RequestRejected);
            assert_eq!(
                StripeChargeError::new(classify(&other), other).outcome(),
                StripeChargeOutcome::NotCharged
            );
        }
    }

    #[test]
    fn test_classify_unknown_outcomes() {
        for stripe in [
            fields(None, None),
            fields(Some(500), Some("api_error")),
            fields(Some(503), None),
            fields(Some(200), Some("card_error")),
            fields(Some(302), Some("card_error")),
            fields(Some(0), Some("card_error")),
            fields(Some(400), Some("api_error")),
            StripeErrorFields {
                status: Some("processing".into()),
                ..fields(Some(402), Some("card_error"))
            },
        ] {
            let code = classify(&stripe);
            assert_eq!(code, StripeChargeCode::OutcomeUnknown, "{stripe:?}");
            assert_eq!(
                StripeChargeError::new(code, stripe).outcome(),
                StripeChargeOutcome::Unknown
            );
        }
        // A refusal whose PaymentIntent holds no charge is still a refusal.
        let canceled = StripeErrorFields {
            status: Some("requires_payment_method".into()),
            ..fields(Some(402), Some("card_error"))
        };
        assert_eq!(classify(&canceled), StripeChargeCode::CardDeclined);
    }

    #[test]
    fn test_api_error_fields() {
        let error = serde_json::json!({
            "type": "card_error",
            "code": "card_declined",
            "decline_code": "stolen_card",
            "param": "",
            "message": "Your card was declined.",
            "payment_intent": { "id": "pi_1", "status": "requires_payment_method" },
        });
        let fields = api_error_fields(&error);
        assert_eq!(fields.error_type.as_deref(), Some("card_error"));
        assert_eq!(fields.code.as_deref(), Some("card_declined"));
        assert_eq!(fields.decline_code.as_deref(), Some("stolen_card"));
        assert_eq!(fields.param, None);
        assert_eq!(fields.payment_intent.as_deref(), Some("pi_1"));
        assert_eq!(fields.status.as_deref(), Some("requires_payment_method"));
    }
}
