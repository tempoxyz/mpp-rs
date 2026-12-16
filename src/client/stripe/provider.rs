//! Stripe payment provider for client-side credential creation.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::client::PaymentProvider;
use crate::error::{MppError, ResultExt};
use crate::protocol::core::{PaymentChallenge, PaymentCredential};
use crate::protocol::intents::ChargeRequest;
use crate::protocol::methods::stripe::types::CreateTokenResult;
use crate::protocol::methods::stripe::{
    StripeCredentialPayload, StripeMethodDetails, INTENT_CHARGE, METHOD_NAME,
};

/// Parameters passed to the `create_token` callback.
///
/// Matches the mppx `OnChallengeParameters` shape.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CreateTokenParams {
    /// Payment amount in smallest currency unit.
    pub amount: String,
    /// Three-letter ISO currency code.
    pub currency: String,
    /// Stripe Business Network profile ID.
    pub network_id: String,
    /// SPT expiration as Unix timestamp (seconds).
    pub expires_at: u64,
    /// Optional metadata from the challenge's methodDetails.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<std::collections::HashMap<String, String>>,
    /// Whether the seller's Stripe account is in live mode, when the
    /// Challenge says (`methodDetails.livemode`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub livemode: Option<bool>,
    /// The full challenge as JSON, for advanced use cases.
    #[serde(skip)]
    pub challenge: serde_json::Value,
}

/// Client-side Stripe payment provider.
///
/// Handles 402 challenges with `method="stripe"` by creating an SPT via
/// the user-provided `create_token` callback and returning a credential.
///
/// # Example
///
/// ```ignore
/// use mpp::client::stripe::StripeProvider;
/// use mpp::protocol::methods::stripe::CreateTokenResult;
///
/// let provider = StripeProvider::new(|params| {
///     Box::pin(async move {
///         let resp = reqwest::Client::new()
///             .post("https://my-server.com/api/create-spt")
///             .json(&params)
///             .send().await.map_err(|e| mpp::MppError::Http(e.to_string()))?
///             .json::<serde_json::Value>().await
///             .map_err(|e| mpp::MppError::Http(e.to_string()))?;
///         Ok(CreateTokenResult {
///             spt: resp["spt"].as_str().unwrap().to_string(),
///             external_id: None,
///         })
///     })
/// });
/// ```
type CreateTokenFn = dyn Fn(
        CreateTokenParams,
    ) -> Pin<Box<dyn Future<Output = Result<CreateTokenResult, MppError>> + Send>>
    + Send
    + Sync;

#[derive(Clone)]
pub struct StripeProvider {
    create_token: Arc<CreateTokenFn>,
    livemode: Option<bool>,
}

impl StripeProvider {
    /// Create a new Stripe provider with the given SPT creation callback.
    ///
    /// The callback receives [`CreateTokenParams`] and should return a
    /// [`CreateTokenResult`] containing the SPT and optional external ID.
    pub fn new<F>(create_token: F) -> Self
    where
        F: Fn(
                CreateTokenParams,
            )
                -> Pin<Box<dyn Future<Output = Result<CreateTokenResult, MppError>> + Send>>
            + Send
            + Sync
            + 'static,
    {
        Self {
            create_token: Arc::new(create_token),
            livemode: None,
        }
    }

    /// Create a provider that pays with a Shared Payment Token the wallet
    /// already holds, such as one issued after the user approved the payment.
    ///
    /// The same token goes into every credential, as mppx's string `spt`
    /// option does. To choose a token per challenge, use [`Self::new`], whose
    /// callback receives each challenge's terms. An empty token fails at
    /// payment time with "An SPT is required to pay".
    pub fn with_spt(spt: impl Into<String>) -> Self {
        let spt = spt.into();
        Self::new(move |_| {
            let spt = spt.clone();
            Box::pin(async move { Ok(CreateTokenResult::from(spt)) })
        })
    }

    /// Pay with live (`true`) or test (`false`) SPTs, as mppx's `livemode`
    /// option does. A Challenge whose `methodDetails.livemode` says it is for
    /// the other mode is refused before `create_token` runs; a Challenge
    /// that does not say is paid as before.
    pub fn with_livemode(mut self, livemode: bool) -> Self {
        self.livemode = Some(livemode);
        self
    }
}

impl StripeProvider {
    /// Why this client refuses `challenge`: its `methodDetails.livemode` names the
    /// other mode than [`with_livemode`](Self::with_livemode) set.
    fn mode_mismatch(&self, challenge: &PaymentChallenge) -> Option<String> {
        let client = self.livemode?;
        let request: ChargeRequest = challenge.request.decode().ok()?;
        let offered = request
            .method_details
            .as_ref()?
            .get("livemode")?
            .as_bool()?;
        (client != offered).then(|| {
            format!(
                "This client pays in {} mode, but the challenge is for {} mode.",
                mode(client),
                mode(offered)
            )
        })
    }
}

/// Names a Stripe mode in errors.
fn mode(livemode: bool) -> &'static str {
    if livemode {
        "live"
    } else {
        "test"
    }
}

impl PaymentProvider for StripeProvider {
    fn supports(&self, method: &str, intent: &str) -> bool {
        method == METHOD_NAME && intent == INTENT_CHARGE
    }

    async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
        challenge.validate_for_charge(METHOD_NAME)?;

        let request: ChargeRequest = challenge
            .request
            .decode()
            .mpp_config("failed to decode challenge request")?;

        let details: StripeMethodDetails = request
            .method_details
            .as_ref()
            .map(|v| serde_json::from_value(v.clone()))
            .transpose()
            .mpp_config("invalid methodDetails")?
            .unwrap_or_default();
        if details.network_id.is_empty() {
            return Err(MppError::InvalidConfig(
                "networkId is required in challenge methodDetails".into(),
            ));
        }
        if let (Some(client), Some(challenge)) = (self.livemode, details.livemode) {
            if client != challenge {
                return Err(MppError::InvalidConfig(format!(
                    "This client pays in {} mode, but the challenge is for {} mode.",
                    mode(client),
                    mode(challenge)
                )));
            }
        }

        let expires_at = challenge
            .expires
            .as_ref()
            .and_then(|e| {
                time::OffsetDateTime::parse(e, &time::format_description::well_known::Rfc3339).ok()
            })
            .map(|dt| dt.unix_timestamp() as u64)
            .unwrap_or_else(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
                    + 3600
            });

        let params = CreateTokenParams {
            amount: request.amount,
            currency: request.currency,
            network_id: details.network_id,
            expires_at,
            metadata: details.metadata,
            livemode: details.livemode,
            challenge: serde_json::to_value(challenge).unwrap_or_default(),
        };

        let result = (self.create_token)(params).await?;
        if result.spt.is_empty() {
            return Err(MppError::InvalidConfig("An SPT is required to pay".into()));
        }

        // A request-bound externalId must be echoed; servers reject a mismatch.
        let payload = StripeCredentialPayload {
            spt: result.spt,
            external_id: request.external_id.or(result.external_id),
        };

        Ok(PaymentCredential::new(challenge.to_echo(), payload))
    }

    /// Skips offers for the other mode than [`with_livemode`](StripeProvider::with_livemode)
    /// set, which `pay` would refuse, so a payable offer can be chosen.
    fn select_challenge<'a>(
        &self,
        challenges: &[&'a PaymentChallenge],
    ) -> Option<&'a PaymentChallenge> {
        challenges
            .iter()
            .copied()
            .find(|challenge| self.mode_mismatch(challenge).is_none())
    }

    fn rejection_reason(&self, challenge: &PaymentChallenge) -> Option<String> {
        self.mode_mismatch(challenge)
    }

    fn accept_payment_header(&self) -> Option<String> {
        Some(crate::protocol::core::accept_payment::from_methods(&[(
            METHOD_NAME,
            INTENT_CHARGE,
        )]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::core::Base64UrlJson;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    #[test]
    fn test_supports() {
        let provider = StripeProvider::new(|_| {
            Box::pin(async { Ok(CreateTokenResult::from("spt_test".to_string())) })
        });

        assert!(provider.supports("stripe", "charge"));
        assert!(!provider.supports("tempo", "charge"));
        assert!(!provider.supports("stripe", "session"));
    }

    #[tokio::test]
    async fn test_pay_rejects_expired_challenge_before_creating_token() {
        let called = Arc::new(AtomicBool::new(false));
        let provider = StripeProvider::new({
            let called = called.clone();
            move |_| {
                called.store(true, Ordering::SeqCst);
                Box::pin(async { Ok(CreateTokenResult::from("spt_test".to_string())) })
            }
        });
        let request = ChargeRequest {
            amount: "1000".to_string(),
            currency: "usd".to_string(),
            method_details: Some(serde_json::json!({
                "networkId": "internal",
                "paymentMethodTypes": ["card"]
            })),
            ..Default::default()
        };
        let challenge = PaymentChallenge::new(
            "challenge-123",
            "api.example.com",
            "stripe",
            "charge",
            Base64UrlJson::from_typed(&request).unwrap(),
        )
        .with_expires("2020-01-01T00:00:00Z");

        let err = provider.pay(&challenge).await.unwrap_err();

        assert!(matches!(err, MppError::PaymentExpired(_)));
        assert!(!called.load(Ordering::SeqCst));
    }

    fn charge_challenge(
        external_id: Option<&str>,
        method_details: Option<serde_json::Value>,
    ) -> PaymentChallenge {
        let request = ChargeRequest {
            amount: "1000".to_string(),
            currency: "usd".to_string(),
            external_id: external_id.map(str::to_string),
            method_details,
            ..Default::default()
        };
        PaymentChallenge::new(
            "challenge-123",
            "api.example.com",
            "stripe",
            "charge",
            Base64UrlJson::from_typed(&request).unwrap(),
        )
    }

    #[tokio::test]
    async fn test_pay_echoes_request_external_id() {
        // (request externalId, create_token externalId, expected payload externalId)
        let cases = [
            (Some("order-123"), None, Some("order-123")),
            (Some("order-123"), Some("client-ref"), Some("order-123")),
            (None, Some("client-ref"), Some("client-ref")),
        ];

        for (request_id, token_id, expected) in cases {
            let provider = StripeProvider::new(move |_| {
                Box::pin(async move {
                    Ok(CreateTokenResult {
                        spt: "spt_test".to_string(),
                        external_id: token_id.map(str::to_string),
                    })
                })
            });
            let challenge = charge_challenge(
                request_id,
                Some(serde_json::json!({
                    "networkId": "internal",
                    "paymentMethodTypes": ["card"]
                })),
            );

            let credential = provider.pay(&challenge).await.unwrap();

            let payload: StripeCredentialPayload = credential.payload_as().unwrap();
            assert_eq!(payload.external_id.as_deref(), expected);
        }
    }

    #[tokio::test]
    async fn test_pay_with_held_spt() {
        let provider = StripeProvider::with_spt("spt_held_123");
        let challenge = charge_challenge(
            Some("order_456"),
            Some(serde_json::json!({
                "networkId": "internal",
                "paymentMethodTypes": ["card"]
            })),
        );

        let credential = provider.pay(&challenge).await.unwrap();

        let payload: StripeCredentialPayload = credential.payload_as().unwrap();
        assert_eq!(payload.spt, "spt_held_123");
        assert_eq!(payload.external_id.as_deref(), Some("order_456"));
    }

    #[tokio::test]
    async fn test_pay_rejects_empty_spt() {
        let challenge = charge_challenge(
            None,
            Some(serde_json::json!({
                "networkId": "internal",
                "paymentMethodTypes": ["card"]
            })),
        );
        let providers = [
            StripeProvider::with_spt(""),
            StripeProvider::new(|_| Box::pin(async { Ok(CreateTokenResult::from(String::new())) })),
        ];

        for provider in providers {
            let err = provider.pay(&challenge).await.unwrap_err();
            assert!(
                matches!(&err, MppError::InvalidConfig(msg) if msg == "An SPT is required to pay"),
                "{err}"
            );
        }
    }

    #[tokio::test]
    async fn test_pay_rejects_missing_network_id() {
        let cases = [
            None,
            Some(serde_json::json!({
                "networkId": "",
                "paymentMethodTypes": ["card"]
            })),
        ];

        for method_details in cases {
            let called = Arc::new(AtomicBool::new(false));
            let provider = StripeProvider::new({
                let called = called.clone();
                move |_| {
                    called.store(true, Ordering::SeqCst);
                    Box::pin(async { Ok(CreateTokenResult::from("spt_test".to_string())) })
                }
            });

            let err = provider
                .pay(&charge_challenge(None, method_details))
                .await
                .unwrap_err();

            assert!(matches!(err, MppError::InvalidConfig(_)), "{err}");
            assert!(!called.load(Ordering::SeqCst));
        }
    }

    fn livemode_challenge(livemode: Option<bool>) -> PaymentChallenge {
        let mut details = serde_json::json!({
            "networkId": "profile_123",
            "paymentMethodTypes": ["card"]
        });
        if let Some(livemode) = livemode {
            details["livemode"] = serde_json::Value::Bool(livemode);
        }
        charge_challenge(None, Some(details))
    }

    #[tokio::test]
    async fn test_pay_gives_challenge_livemode_to_create_token() {
        let seen = Arc::new(std::sync::Mutex::new(None));
        let provider = StripeProvider::new({
            let seen = seen.clone();
            move |params| {
                *seen.lock().unwrap() = Some(params.livemode);
                Box::pin(async { Ok(CreateTokenResult::from("spt_test".to_string())) })
            }
        });

        provider
            .pay(&livemode_challenge(Some(false)))
            .await
            .unwrap();

        assert_eq!(*seen.lock().unwrap(), Some(Some(false)));
    }

    #[tokio::test]
    async fn test_pay_accepts_same_mode_or_unstated_mode() {
        let provider = StripeProvider::new(|_| {
            Box::pin(async { Ok(CreateTokenResult::from("spt_test".to_string())) })
        })
        .with_livemode(false);

        for livemode in [Some(false), None] {
            provider.pay(&livemode_challenge(livemode)).await.unwrap();
        }
    }

    #[test]
    fn test_select_challenge_skips_offers_for_the_other_mode() {
        let provider = StripeProvider::new(|_| {
            Box::pin(async { Ok(CreateTokenResult::from("spt_test".to_string())) })
        })
        .with_livemode(true);
        let test = livemode_challenge(Some(false));
        let live = livemode_challenge(Some(true));
        let unstated = livemode_challenge(None);

        let selected = provider.select_challenge(&[&test, &live]).unwrap();
        assert!(std::ptr::eq(selected, &live));
        let selected = provider.select_challenge(&[&test, &unstated]).unwrap();
        assert!(std::ptr::eq(selected, &unstated));
        assert!(provider.select_challenge(&[&test]).is_none());
        assert_eq!(
            provider.rejection_reason(&test).as_deref(),
            Some("This client pays in live mode, but the challenge is for test mode.")
        );
        assert_eq!(provider.rejection_reason(&live), None);

        // Without a mode, every offer stays payable.
        let any = StripeProvider::new(|_| {
            Box::pin(async { Ok(CreateTokenResult::from("spt_test".to_string())) })
        });
        let selected = any.select_challenge(&[&test, &live]).unwrap();
        assert!(std::ptr::eq(selected, &test));
    }

    #[tokio::test]
    async fn test_pay_rejects_other_mode_before_creating_token() {
        let called = Arc::new(AtomicBool::new(false));
        let provider = StripeProvider::new({
            let called = called.clone();
            move |_| {
                called.store(true, Ordering::SeqCst);
                Box::pin(async { Ok(CreateTokenResult::from("spt_test".to_string())) })
            }
        })
        .with_livemode(true);

        let err = provider
            .pay(&livemode_challenge(Some(false)))
            .await
            .unwrap_err();

        assert!(matches!(err, MppError::InvalidConfig(_)), "{err}");
        assert!(
            err.to_string()
                .contains("This client pays in live mode, but the challenge is for test mode."),
            "{err}"
        );
        assert!(!called.load(Ordering::SeqCst));
    }
}
