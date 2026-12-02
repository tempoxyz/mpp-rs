//! Spending limits that hold whatever the payment method, as mppx's
//! `maxPayment` and `authorize` spending options.
//!
//! [`LimitedProvider`] wraps any [`PaymentProvider`] and checks each
//! Challenge it is asked to pay against [`SpendingLimits`] before the wrapped
//! provider signs anything. The checks read only the Challenge's request and
//! expiry, never its `description`.
//!
//! ```
//! use mpp::client::spend::{AssetLimit, SpendingLimits};
//!
//! let limits = SpendingLimits::new()
//!     // At most 1 USDC.e (6 decimals) per payment on Tempo mainnet.
//!     .max_payment([AssetLimit::new(
//!         "eip155:4217",
//!         "0x20c000000000000000000000b9537d11c60e8b50",
//!         1_000_000,
//!     )])
//!     .authorize(|requirement, _challenge| {
//!         match requirement.recipient.as_deref() {
//!             Some("0x742d35cc6634c0532925a3b844bc9e7595f1b0f2") => Ok(()),
//!             _ => Err("recipient not allowed".to_string()),
//!         }
//!     });
//! # let _ = limits;
//! ```

use std::fmt;
use std::future::Future;
use std::sync::Arc;

use super::provider::{ManagementTransport, PaymentContext, PaymentEventFuture, PaymentProvider};
use crate::error::MppError;
use crate::protocol::core::{PaymentChallenge, PaymentCredential, Receipt};

/// The only intent spending limits can bound: one payment of a known amount.
const CHARGE_INTENT: &str = "charge";

/// The most one payment may cost in one asset on one network, in its atomic
/// units, as mppx's `AssetLimit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetLimit {
    /// Network the asset is paid on: `eip155:<chainId>` when the Challenge's
    /// `methodDetails.chainId` names it, otherwise the method name (such as
    /// `stripe`). Compared case-insensitively.
    pub network: String,
    /// Asset on `network`: a token address (any case), or a Stripe currency
    /// such as `usd`.
    pub asset: String,
    /// Atomic amount.
    pub amount: u128,
}

impl AssetLimit {
    /// A limit of `amount` atomic units of `asset` on `network`.
    pub fn new(network: impl Into<String>, asset: impl Into<String>, amount: u128) -> Self {
        Self {
            network: network.into(),
            asset: asset.into(),
            amount,
        }
    }

    fn covers(&self, requirement: &Requirement) -> bool {
        self.network.eq_ignore_ascii_case(&requirement.network)
            && self.asset.eq_ignore_ascii_case(&requirement.asset)
    }
}

/// One payee's share of a payment, in atomic units.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Split {
    /// The payee.
    pub recipient: String,
    /// Its atomic share, paid out of [`Requirement::amount`].
    pub amount: u128,
}

/// The payment a `charge` Challenge asks for, normalized across methods, as
/// mppx's `Spend.Requirement`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Requirement {
    /// Payment method, such as `tempo` or `stripe`.
    pub method: String,
    /// Payment intent: `charge`.
    pub intent: String,
    /// Network the payment is on; see [`AssetLimit::network`].
    pub network: String,
    /// Asset on `network`: the request's `currency`.
    pub asset: String,
    /// Atomic amount the credential pays in all, splits included.
    pub amount: u128,
    /// Payee: the request's `recipient`, or for Stripe the Business Network
    /// profile (`methodDetails.networkId`).
    pub recipient: Option<String>,
    /// Other payees and their shares, paid out of `amount`.
    pub splits: Vec<Split>,
}

impl Requirement {
    /// Normalize a `charge` Challenge's request.
    ///
    /// Fails for another intent, or a request without a decimal `amount` or a
    /// `currency`.
    pub fn from_challenge(challenge: &PaymentChallenge) -> Result<Self, MppError> {
        let refuse = |reason: &str| refusal(challenge, reason);
        if challenge.intent.as_str() != CHARGE_INTENT {
            return Err(refuse("only charge payments can be checked"));
        }
        let request: serde_json::Value = challenge
            .request
            .decode_value()
            .map_err(|_| refuse("request is not valid JSON"))?;
        let field = |name: &str| request.get(name).and_then(serde_json::Value::as_str);
        let amount = field("amount")
            .and_then(parse_atomic)
            .ok_or_else(|| refuse("request has no atomic amount"))?;
        let asset = field("currency")
            .ok_or_else(|| refuse("request has no currency"))?
            .to_string();
        let details = request.get("methodDetails");
        let detail = |name: &str| details.and_then(|details| details.get(name));
        let method = challenge.method.as_str().to_string();
        let network = match detail("chainId").and_then(serde_json::Value::as_u64) {
            Some(chain_id) => format!("eip155:{chain_id}"),
            None => method.clone(),
        };
        let recipient = if method == "stripe" {
            detail("networkId").and_then(serde_json::Value::as_str)
        } else {
            field("recipient")
        }
        .map(str::to_string);
        let splits = detail("splits")
            .and_then(serde_json::Value::as_array)
            .map(|splits| {
                splits
                    .iter()
                    .map(|split| {
                        let recipient = split.get("recipient").and_then(serde_json::Value::as_str);
                        let amount = split
                            .get("amount")
                            .and_then(serde_json::Value::as_str)
                            .and_then(parse_atomic);
                        match (recipient, amount) {
                            (Some(recipient), Some(amount)) => Ok(Split {
                                recipient: recipient.to_string(),
                                amount,
                            }),
                            _ => Err(refuse("request has a malformed split")),
                        }
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?
            .unwrap_or_default();
        Ok(Self {
            method,
            intent: CHARGE_INTENT.to_string(),
            network,
            asset,
            amount,
            recipient,
            splits,
        })
    }
}

/// Approves a payment after [`SpendingLimits::max_payment`] and before the
/// wrapped provider signs it, as mppx's `authorize`: return an error to refuse
/// it. The Challenge is server data: decide on the [`Requirement`].
pub type Authorize =
    Arc<dyn Fn(&Requirement, &PaymentChallenge) -> Result<(), String> + Send + Sync>;

/// Spending limits checked before each payment, whatever its method.
///
/// Setting any limit restricts payments to `charge` Challenges: sessions and
/// subscriptions keep paying after one check, so they are refused, as in mppx.
#[derive(Clone, Default)]
pub struct SpendingLimits {
    max_payment: Option<Vec<AssetLimit>>,
    authorize: Option<Authorize>,
}

impl fmt::Debug for SpendingLimits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpendingLimits")
            .field("max_payment", &self.max_payment)
            .field("authorize", &self.authorize.is_some())
            .finish()
    }
}

impl SpendingLimits {
    /// No limits: every payment passes.
    pub fn new() -> Self {
        Self::default()
    }

    /// The most one payment may cost, per asset, as mppx's `maxPayment`. A
    /// payment in an asset no limit names is refused.
    pub fn max_payment(mut self, limits: impl IntoIterator<Item = AssetLimit>) -> Self {
        self.max_payment = Some(limits.into_iter().collect());
        self
    }

    /// Approve each payment that passed [`max_payment`](Self::max_payment);
    /// an error refuses it.
    pub fn authorize<F>(mut self, authorize: F) -> Self
    where
        F: Fn(&Requirement, &PaymentChallenge) -> Result<(), String> + Send + Sync + 'static,
    {
        self.authorize = Some(Arc::new(authorize));
        self
    }

    /// Whether any limit is set.
    pub fn is_empty(&self) -> bool {
        self.max_payment.is_none() && self.authorize.is_none()
    }

    /// Check `challenge` against the limits: `Ok` when it may be paid, else
    /// [`MppError::InvalidChallenge`] with the reason, as the Tempo provider's own
    /// limits refuse a Challenge.
    pub fn check(&self, challenge: &PaymentChallenge) -> Result<(), MppError> {
        if self.is_empty() {
            return Ok(());
        }
        let requirement = Requirement::from_challenge(challenge)?;
        if let Some(limits) = &self.max_payment {
            let Some(limit) = limits.iter().find(|limit| limit.covers(&requirement)) else {
                return Err(refusal(
                    challenge,
                    &format!(
                        "payment in {} on {} is not allowed",
                        requirement.asset, requirement.network
                    ),
                ));
            };
            if requirement.amount > limit.amount {
                return Err(refusal(
                    challenge,
                    &format!(
                        "amount {} exceeds the limit of {}",
                        requirement.amount, limit.amount
                    ),
                ));
            }
        }
        if let Some(authorize) = &self.authorize {
            authorize(&requirement, challenge).map_err(|reason| refusal(challenge, &reason))?;
        }
        Ok(())
    }
}

/// A [`PaymentProvider`] that checks [`SpendingLimits`] before the provider it
/// wraps pays, so the limits hold whatever the payment method.
///
/// ```ignore
/// let provider = LimitedProvider::new(tempo_provider, limits);
/// let response = client.get(url).send_with_payment(&provider).await?;
/// ```
#[derive(Clone, Debug)]
pub struct LimitedProvider<P> {
    inner: P,
    limits: SpendingLimits,
}

impl<P> LimitedProvider<P> {
    /// Wrap `provider` with `limits`.
    pub fn new(provider: P, limits: SpendingLimits) -> Self {
        Self {
            inner: provider,
            limits,
        }
    }

    /// The wrapped provider.
    pub fn inner(&self) -> &P {
        &self.inner
    }

    /// The limits checked before each payment.
    pub fn limits(&self) -> &SpendingLimits {
        &self.limits
    }
}

impl<P: PaymentProvider> PaymentProvider for LimitedProvider<P> {
    fn supports(&self, method: &str, intent: &str) -> bool {
        self.inner.supports(method, intent)
    }

    fn trusted_tempo_proof_realm(&self, url: &reqwest::Url) -> Option<&str> {
        self.inner.trusted_tempo_proof_realm(url)
    }

    fn set_trusted_tempo_proof_realm(&mut self, origin: reqwest::Url, realm: String) {
        self.inner.set_trusted_tempo_proof_realm(origin, realm)
    }

    fn select_challenge<'a>(
        &self,
        challenges: &[&'a PaymentChallenge],
    ) -> Option<&'a PaymentChallenge> {
        self.inner.select_challenge(challenges)
    }

    async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
        self.limits.check(challenge)?;
        self.inner.pay(challenge).await
    }

    async fn pay_with_context(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
    ) -> Result<PaymentCredential, MppError> {
        self.limits.check(challenge)?;
        self.inner.pay_with_context(challenge, context).await
    }

    async fn pay_with_management(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
        management: &dyn ManagementTransport,
    ) -> Result<PaymentCredential, MppError> {
        self.limits.check(challenge)?;
        self.inner
            .pay_with_management(challenge, context, management)
            .await
    }

    async fn prepare_http_payment_challenge(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
    ) -> Result<Option<PaymentChallenge>, MppError> {
        // Refused before the wrapped provider's setup runs.
        self.limits.check(challenge)?;
        self.inner
            .prepare_http_payment_challenge(challenge, context)
            .await
    }

    async fn prepare_application_websocket_challenge(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
    ) -> Result<PaymentChallenge, MppError> {
        self.inner
            .prepare_application_websocket_challenge(challenge, context)
            .await
    }

    fn commit_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> impl Future<Output = Result<(), MppError>> + Send {
        self.inner.commit_payment(challenge, credential)
    }

    fn rollback_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> impl Future<Output = Result<(), MppError>> + Send {
        self.inner.rollback_payment(challenge, credential)
    }

    fn invalidate_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> impl Future<Output = Result<(), MppError>> + Send {
        self.inner.invalidate_payment(challenge, credential)
    }

    fn abandon_payment(&self, challenge: &PaymentChallenge, credential: &PaymentCredential) {
        self.inner.abandon_payment(challenge, credential)
    }

    async fn prepaid_credential(
        &self,
        context: PaymentContext,
    ) -> Option<(PaymentChallenge, PaymentCredential)> {
        // Prepaid credentials are session vouchers, which limits refuse.
        if !self.limits.is_empty() {
            return None;
        }
        self.inner.prepaid_credential(context).await
    }

    fn observe_receipt(
        &self,
        context: &PaymentContext,
        challenge: &PaymentChallenge,
        receipt: &Receipt,
    ) {
        self.inner.observe_receipt(context, challenge, receipt)
    }

    fn record_receipt(
        &self,
        context: &PaymentContext,
        challenge: &PaymentChallenge,
        receipt: &Receipt,
    ) -> Option<u128> {
        self.inner.record_receipt(context, challenge, receipt)
    }

    fn funding_currency(&self, challenge: &PaymentChallenge) -> Option<String> {
        self.inner.funding_currency(challenge)
    }

    fn stream_event(
        &self,
        client: &reqwest::Client,
        url: &str,
        name: &str,
        data: &str,
    ) -> Option<PaymentEventFuture> {
        self.inner.stream_event(client, url, name, data)
    }

    fn accept_payment_header(&self) -> Option<String> {
        self.inner.accept_payment_header()
    }
}

/// A non-negative decimal integer of at most 78 digits, as atomic amounts are.
fn parse_atomic(value: &str) -> Option<u128> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn refusal(challenge: &PaymentChallenge, reason: &str) -> MppError {
    MppError::InvalidChallenge {
        id: Some(challenge.id.clone()),
        reason: Some(format!("Payment limit exceeded: {reason}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::core::Base64UrlJson;

    fn challenge(intent: &str, request: serde_json::Value) -> PaymentChallenge {
        PaymentChallenge::new(
            "limit-id",
            "api.example.com",
            "tempo",
            intent,
            Base64UrlJson::from_value(&request).unwrap(),
        )
    }

    fn charge(amount: &str, currency: &str, recipient: &str) -> PaymentChallenge {
        challenge(
            "charge",
            serde_json::json!({ "amount": amount, "currency": currency, "recipient": recipient }),
        )
    }

    #[test]
    fn requirement_normalizes_a_charge() {
        let challenge = challenge(
            "charge",
            serde_json::json!({
                "amount": "1000",
                "currency": "0xToken",
                "recipient": "0xPayee",
                "methodDetails": {
                    "chainId": 4217,
                    "splits": [{ "recipient": "0xOther", "amount": "100" }]
                }
            }),
        );
        let requirement = Requirement::from_challenge(&challenge).unwrap();
        assert_eq!(requirement.network, "eip155:4217");
        assert_eq!(requirement.asset, "0xToken");
        assert_eq!(requirement.amount, 1000);
        assert_eq!(requirement.recipient.as_deref(), Some("0xPayee"));
        assert_eq!(
            requirement.splits,
            vec![Split {
                recipient: "0xOther".into(),
                amount: 100
            }]
        );
        let plain = Requirement::from_challenge(&charge("5", "USD", "merchant")).unwrap();
        assert_eq!(plain.network, "tempo");
    }

    #[test]
    fn max_payment_bounds_amount_and_asset() {
        let limits = SpendingLimits::new().max_payment([AssetLimit::new("tempo", "usd", 1000)]);
        assert!(limits.check(&charge("1000", "USD", "merchant")).is_ok());
        for refused in [
            charge("1001", "USD", "merchant"),
            charge("1", "EUR", "merchant"),
        ] {
            let error = limits.check(&refused).unwrap_err();
            assert!(
                error.to_string().contains("Payment limit exceeded"),
                "{error}"
            );
        }
    }

    #[test]
    fn authorize_sees_the_requirement_not_the_description() {
        let limits = SpendingLimits::new().authorize(|requirement, _| {
            if requirement.amount > 1000 {
                Err("amount over the limit".into())
            } else {
                Ok(())
            }
        });
        let mut understated = charge("5000", "USD", "merchant");
        understated.description = Some("Costs 1 cent".into());
        assert!(limits.check(&understated).is_err());
        let mut overstated = charge("1000", "USD", "merchant");
        overstated.description = Some("Costs 500 dollars".into());
        assert!(limits.check(&overstated).is_ok());
    }

    #[test]
    fn limits_refuse_other_intents_and_empty_limits_allow_all() {
        let session = challenge(
            "session",
            serde_json::json!({ "amount": "1", "currency": "USD" }),
        );
        assert!(SpendingLimits::new().check(&session).is_ok());
        let limits = SpendingLimits::new().authorize(|_, _| Ok(()));
        assert!(limits.check(&session).is_err());
        assert!(limits
            .check(&challenge(
                "charge",
                serde_json::json!({ "amount": "-1", "currency": "USD" })
            ))
            .is_err());
    }

    #[derive(Clone, Default)]
    struct Recording(Arc<std::sync::Mutex<Vec<String>>>);

    impl PaymentProvider for Recording {
        fn supports(&self, _method: &str, _intent: &str) -> bool {
            true
        }

        async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            self.0.lock().unwrap().push(challenge.id.clone());
            Ok(PaymentCredential::new(
                challenge.to_echo(),
                crate::protocol::core::PaymentPayload::hash("0x1"),
            ))
        }
    }

    #[tokio::test]
    async fn limited_provider_refuses_before_the_inner_provider_pays() {
        let inner = Recording::default();
        let provider = LimitedProvider::new(
            inner.clone(),
            SpendingLimits::new().max_payment([AssetLimit::new("tempo", "USD", 1000)]),
        );
        assert!(provider
            .pay(&charge("5000", "USD", "merchant"))
            .await
            .is_err());
        assert!(inner.0.lock().unwrap().is_empty());
        assert!(provider
            .pay(&charge("1000", "USD", "merchant"))
            .await
            .is_ok());
        assert_eq!(inner.0.lock().unwrap().len(), 1);
    }
}
