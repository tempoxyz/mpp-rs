//! Spending limits that hold whatever the payment method, as mppx's
//! `maxPayment` and `authorize` spending options.
//!
//! [`LimitedProvider`] wraps any [`PaymentProvider`] and checks each
//! Challenge it is asked to pay against [`SpendingLimits`] before the wrapped
//! provider signs anything. The checks read only the Challenge's request and
//! expiry, never its `description`.
//!
//! The limits bound what the Challenge asks for: its `amount` of its
//! `currency`, the asset the payee receives, plus any fee the wrapped
//! provider pays on top of it in that asset
//! ([`PaymentProvider::payment_fee`], such as a Zone withdrawal fee), as mppx.
//! They do not count network fees or the token the wrapped provider funds the
//! payment from (for example MACH, or a token it swaps from); bound those with
//! the provider's own options.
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
//!         // Recipients are not normalized: compare addresses in any case,
//!         // and refuse payments that pay part of the amount to other payees.
//!         let allowed = requirement.recipient.as_deref().is_some_and(|recipient| {
//!             recipient.eq_ignore_ascii_case("0x742d35cc6634c0532925a3b844bc9e7595f1b0f2")
//!         });
//!         if allowed && requirement.splits.is_empty() {
//!             Ok(())
//!         } else {
//!             Err("recipient not allowed".to_string())
//!         }
//!     });
//! # let _ = limits;
//! ```

use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

use super::provider::{
    sealed, ManagementTransport, PaymentContext, PaymentEventFuture, PaymentProvider,
};
use crate::error::MppError;
use crate::protocol::core::{PaymentChallenge, PaymentCredential, Receipt};

#[cfg(feature = "tempo")]
use super::tempo::zone::fee_limited;
#[cfg(feature = "tempo")]
pub(super) use super::tempo::zone::resume_only;

/// The only intent spending limits can bound: one payment of a known amount.
const CHARGE_INTENT: &str = "charge";

/// The Stripe method, which pays its Business Network profile on no chain.
const STRIPE: &str = "stripe";

/// The most one payment may cost in one asset on one network, in its atomic
/// units, as mppx's `AssetLimit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetLimit {
    /// Network the asset is paid on: `eip155:<chainId>` when the Challenge's
    /// `methodDetails.chainId` names it, otherwise the method name (such as
    /// `stripe`, or `tempo` for a Tempo charge that names no chain). Stripe
    /// charges are always `stripe`. Compared case-insensitively.
    pub network: String,
    /// Asset on `network`, as the Challenge's `currency` names it: the asset
    /// the payee receives, not a token the wrapped provider may fund it from.
    /// A token address matches in any case, with or without its `0x` or
    /// `0X` prefix, and a Stripe currency (such as `usd`) in any case; other
    /// assets match exactly.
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
        if !self.network.eq_ignore_ascii_case(&requirement.network) {
            return false;
        }
        // EVM addresses match as the Tempo provider parses them, in any case
        // and with or without a `0x` or `0X` prefix; Stripe currencies in any case, as in mppx.
        match (evm_address(&self.asset), evm_address(&requirement.asset)) {
            (Some(limit), Some(asset)) => limit == asset,
            _ if requirement.network == STRIPE => {
                self.asset.eq_ignore_ascii_case(&requirement.asset)
            }
            _ => self.asset == requirement.asset,
        }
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
    /// Atomic amount the credential pays in all, splits included. When the
    /// wrapped provider pays a fee on top of the Challenge's `amount` in the
    /// same asset ([`PaymentProvider::payment_fee`], such as a Zone
    /// withdrawal fee), the amount [`LimitedProvider`] checks and authorizes
    /// includes it, as mppx.
    pub amount: u128,
    /// Payee: the request's `recipient`, or for Stripe the Business Network
    /// profile (`methodDetails.networkId`). Copied as the request spells it,
    /// not normalized: compare addresses in any case.
    pub recipient: Option<String>,
    /// Other payees and their shares, paid out of `amount`. Always empty for
    /// Stripe, which pays the whole amount to `recipient`.
    pub splits: Vec<Split>,
}

impl Requirement {
    /// Normalize a `charge` Challenge's request.
    ///
    /// Fails for another intent, or a request without a decimal `amount` or a
    /// `currency`.
    pub fn from_challenge(challenge: &PaymentChallenge) -> Result<Self, MppError> {
        #[cfg(test)]
        tests::NORMALIZED.with(|count| count.set(count.get() + 1));
        let refuse = |reason: &str| refusal(challenge, reason);
        if !challenge
            .intent
            .as_str()
            .eq_ignore_ascii_case(CHARGE_INTENT)
        {
            return Err(refuse("only charge payments can be checked"));
        }
        // Read the request as the provider that pays it decodes it: from its
        // JCS form, so a respelled number (`4217.0` for `4217`) names the
        // same chain here as it does there.
        let request: serde_json::Value = challenge
            .request
            .decode()
            .map_err(|_| refuse("request is not valid JSON"))?;
        let field = |name: &str| request.get(name).and_then(serde_json::Value::as_str);
        let amount = field("amount")
            .and_then(parse_atomic)
            .ok_or_else(|| refuse("request has no atomic amount"))?;
        let asset = field("currency")
            .ok_or_else(|| refuse("request has no currency"))?
            .to_string();
        let details = request
            .get("methodDetails")
            .filter(|details| !details.is_null());
        // A method reads other shapes too (an array by position), so details
        // this does not read as an object could pay payees it never saw.
        if details.is_some_and(|details| !details.is_object()) {
            return Err(refuse("request has malformed method details"));
        }
        let detail = |name: &str| details.and_then(|details| details.get(name));
        let method = challenge.method.as_str().to_string();
        let stripe = method.eq_ignore_ascii_case(STRIPE);
        // Stripe pays no chain and no splits, whatever the request names.
        let network = match detail("chainId").and_then(serde_json::Value::as_u64) {
            _ if stripe => STRIPE.to_string(),
            Some(chain_id) => format!("eip155:{chain_id}"),
            None => method.clone(),
        };
        let recipient = if stripe {
            detail("networkId").and_then(serde_json::Value::as_str)
        } else {
            field("recipient")
        }
        .map(str::to_string);
        let splits = detail("splits")
            .filter(|_| !stripe)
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
    ///
    /// Each limit bounds the Challenge's `amount` of its `currency`, which the
    /// payee receives, plus any fee [`LimitedProvider`]'s wrapped provider pays
    /// on top of it in that asset, such as a Zone withdrawal fee; network fees
    /// and the token the wrapped provider funds the payment from are not
    /// counted. When several limits cover one asset, the lowest applies.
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
        self.check_bounds(challenge, &requirement)?;
        self.run_authorize(&requirement, challenge)
    }

    /// Every check but `authorize` on `challenge`, whose normalized request
    /// is `requirement`: the expiry and `max_payment`. The intent was checked
    /// when it was normalized.
    fn check_bounds(
        &self,
        challenge: &PaymentChallenge,
        requirement: &Requirement,
    ) -> Result<(), MppError> {
        if challenge.is_expired() {
            return Err(refusal(challenge, "challenge has expired"));
        }
        if let Some(limits) = &self.max_payment {
            // The lowest cap that covers it, whatever the order of the list.
            let cap = limits
                .iter()
                .filter(|limit| limit.covers(requirement))
                .map(|limit| limit.amount)
                .min();
            let Some(cap) = cap else {
                return Err(refusal(
                    challenge,
                    &format!(
                        "payment in {} on {} is not allowed",
                        requirement.asset, requirement.network
                    ),
                ));
            };
            if requirement.amount > cap {
                return Err(refusal(
                    challenge,
                    &format!("amount {} exceeds the limit of {cap}", requirement.amount),
                ));
            }
        }
        Ok(())
    }

    fn run_authorize(
        &self,
        requirement: &Requirement,
        challenge: &PaymentChallenge,
    ) -> Result<(), MppError> {
        match &self.authorize {
            Some(authorize) => {
                authorize(requirement, challenge).map_err(|reason| refusal(challenge, &reason))
            }
            None => Ok(()),
        }
    }
}

/// A [`PaymentProvider`] that checks [`SpendingLimits`] before the provider it
/// wraps pays, so the limits hold whatever the payment method.
///
/// While any limit is set, it supports, advertises and selects only `charge`
/// offers, refuses the selected offer when the limits do not allow it (rather
/// than paying a later offer, as mppx does), refuses session vouchers
/// (prepaid or requested in a stream), and runs `authorize` once per payment: in the pay methods,
/// not in preparation. When it pays, `max_payment` and `authorize` count the
/// fee the wrapped provider quotes on top of the amount
/// ([`PaymentProvider::payment_fee`], such as a Zone withdrawal fee), and the
/// payment fails before signing if that fee has risen by then. A payment the wrapped provider resumes
/// ([`PaymentProvider::resumes_payment`], such as a Zone withdrawal still
/// settling) was checked when it started, so it is paid without checking
/// again, under a new Challenge for the same terms or after its Challenge
/// expires too.
///
/// ```ignore
/// let provider = LimitedProvider::new(tempo_provider, limits);
/// let response = client.get(url).send_with_payment(&provider).await?;
/// ```
#[derive(Clone, Debug)]
pub struct LimitedProvider<P> {
    inner: P,
    limits: SpendingLimits,
    /// The Challenge last selected or paid and its normalized request, so
    /// selecting, preparing and paying one Challenge decode its request once.
    normalized: Arc<Mutex<Option<Normalized>>>,
}

/// A Challenge's normalized request, with what it was normalized from.
#[derive(Debug)]
struct Normalized {
    method: String,
    intent: String,
    request: String,
    requirement: Requirement,
}

impl Normalized {
    fn new(challenge: &PaymentChallenge, requirement: Requirement) -> Self {
        Self {
            method: challenge.method.as_str().to_string(),
            intent: challenge.intent.as_str().to_string(),
            request: challenge.request.raw().to_string(),
            requirement,
        }
    }

    /// Whether `challenge` normalizes to this, being made of the same terms.
    fn is_for(&self, challenge: &PaymentChallenge) -> bool {
        self.request == challenge.request.raw()
            && self.method == challenge.method.as_str()
            && self.intent == challenge.intent.as_str()
    }
}

impl<P> LimitedProvider<P> {
    /// Wrap `provider` with `limits`.
    pub fn new(provider: P, limits: SpendingLimits) -> Self {
        Self {
            inner: provider,
            limits,
            normalized: Arc::default(),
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

impl<P: PaymentProvider> LimitedProvider<P> {
    /// Check `challenge` against the limits and authorize it, then pay it
    /// with `pay`; a payment the wrapped provider resumes is paid as is.
    async fn pay_checked<Fut>(
        &self,
        challenge: &PaymentChallenge,
        pay: impl FnOnce() -> Fut,
    ) -> Result<PaymentCredential, MppError>
    where
        Fut: Future<Output = Result<PaymentCredential, MppError>>,
    {
        if self.limits.is_empty() {
            return pay().await;
        }
        // Checked and authorized when it started, as mppx's `resumes` hook:
        // checked before the expiry, since a Zone withdrawal's Credential can
        // still be redeemed after its Challenge expires. It may only resume.
        if self.inner.resumes_payment(challenge) {
            return resume_only(pay()).await;
        }
        let mut requirement = self.requirement(challenge)?;
        self.limits.check_bounds(challenge, &requirement)?;
        // What the payment costs on top of the amount, such as a Zone
        // withdrawal fee, counts too, as mppx's `fee` spending hook.
        let fee = self.inner.payment_fee(challenge).await?;
        requirement.amount = requirement
            .amount
            .checked_add(fee.unwrap_or(0))
            .ok_or_else(|| refusal(challenge, "amount plus fee overflows"))?;
        // Checked again after the quote, which may have taken a while: the
        // amount plus the fee must fit, and the Challenge must not have
        // expired meanwhile.
        self.limits.check_bounds(challenge, &requirement)?;
        self.limits.run_authorize(&requirement, challenge)?;
        match fee {
            // A fee that rose since it was counted is refused before signing.
            Some(fee) => fee_limited(fee, pay()).await,
            // The wrapped provider doesn't quote fees.
            None => pay().await,
        }
    }

    /// `challenge` normalized, reusing the last normalization of the same
    /// terms.
    fn requirement(&self, challenge: &PaymentChallenge) -> Result<Requirement, MppError> {
        if let Some(requirement) = self.cached(challenge) {
            return Ok(requirement);
        }
        let requirement = Requirement::from_challenge(challenge)?;
        self.remember(challenge, requirement.clone());
        Ok(requirement)
    }

    /// The last normalization, when it was of `challenge`'s terms.
    fn cached(&self, challenge: &PaymentChallenge) -> Option<Requirement> {
        self.normalized
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|normalized| normalized.is_for(challenge))
            .map(|normalized| normalized.requirement.clone())
    }

    fn remember(&self, challenge: &PaymentChallenge, requirement: Requirement) {
        *self
            .normalized
            .lock()
            .unwrap_or_else(PoisonError::into_inner) =
            Some(Normalized::new(challenge, requirement));
    }

    /// Every check but `authorize`, unless paying `challenge` resumes a
    /// payment checked when it started.
    fn check_unless_resumed(&self, challenge: &PaymentChallenge) -> Result<(), MppError> {
        if self.limits.is_empty() || self.inner.resumes_payment(challenge) {
            return Ok(());
        }
        let requirement = self.requirement(challenge)?;
        self.limits.check_bounds(challenge, &requirement)
    }
}

impl<P: PaymentProvider> PaymentProvider for LimitedProvider<P> {
    fn supports(&self, method: &str, intent: &str) -> bool {
        // Limits refuse every intent but charge.
        (self.limits.is_empty() || intent.eq_ignore_ascii_case(CHARGE_INTENT))
            && self.inner.supports(method, intent)
    }

    fn trusted_tempo_proof_realm(&self, url: &reqwest::Url) -> Option<&str> {
        self.inner.trusted_tempo_proof_realm(url)
    }

    fn set_trusted_tempo_proof_realm(&mut self, origin: reqwest::Url, realm: String) {
        self.inner.set_trusted_tempo_proof_realm(origin, realm)
    }

    fn rejection_reason(&self, challenge: &PaymentChallenge) -> Option<String> {
        self.inner.rejection_reason(challenge)
    }

    fn select_challenge<'a>(
        &self,
        challenges: &[&'a PaymentChallenge],
    ) -> Option<&'a PaymentChallenge> {
        if self.limits.is_empty() {
            return self.inner.select_challenge(challenges);
        }
        // Only unexpired offers the limits can read, in the order given, so
        // the wrapped provider ranks them as it would. `max_payment` is not
        // a filter: the selected offer is checked when it is prepared and
        // paid, and refused there rather than paying a later offer, as mppx
        // does.
        let mut requirements = Vec::new();
        let eligible = challenges
            .iter()
            .copied()
            .filter(|&challenge| {
                if self.inner.resumes_payment(challenge) {
                    return true;
                }
                if challenge.is_expired() {
                    return false;
                }
                // The flow selects the prepared Challenge again: reuse its
                // normalization rather than decoding its request a second time.
                let requirement = match self.cached(challenge) {
                    Some(requirement) => requirement,
                    None => match Requirement::from_challenge(challenge) {
                        Ok(requirement) => requirement,
                        Err(_) => return false,
                    },
                };
                requirements.push((challenge, requirement));
                true
            })
            .collect::<Vec<_>>();
        if eligible.is_empty() {
            return None;
        }
        let selected = self.inner.select_challenge(&eligible)?;
        // Kept for the selected offer's preparation and payment.
        if let Some((_, requirement)) = requirements
            .into_iter()
            .find(|(challenge, _)| std::ptr::eq(*challenge, selected))
        {
            self.remember(selected, requirement);
        }
        Some(selected)
    }

    async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
        self.pay_checked(challenge, || self.inner.pay(challenge))
            .await
    }

    async fn pay_with_context(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
    ) -> Result<PaymentCredential, MppError> {
        self.pay_checked(challenge, || {
            self.inner.pay_with_context(challenge, context)
        })
        .await
    }

    async fn pay_with_management(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
        management: &dyn ManagementTransport,
    ) -> Result<PaymentCredential, MppError> {
        self.pay_checked(challenge, || {
            self.inner
                .pay_with_management(challenge, context, management)
        })
        .await
    }

    async fn prepare_http_payment_challenge(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
    ) -> Result<Option<PaymentChallenge>, MppError> {
        // Refused before the wrapped provider's setup runs. `authorize` runs
        // once, when the prepared Challenge is paid.
        self.check_unless_resumed(challenge)?;
        self.inner
            .prepare_http_payment_challenge(challenge, context)
            .await
    }

    async fn prepare_application_websocket_challenge(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
    ) -> Result<PaymentChallenge, MppError> {
        // Refused before the wrapped provider's setup signs anything.
        self.check_unless_resumed(challenge)?;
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

    fn release_unsent_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
        token: sealed::Token,
    ) -> bool {
        self.inner
            .release_unsent_payment(challenge, credential, token)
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

    fn resumes_payment(&self, challenge: &PaymentChallenge) -> bool {
        self.inner.resumes_payment(challenge)
    }

    fn payment_fee(
        &self,
        challenge: &PaymentChallenge,
    ) -> impl Future<Output = Result<Option<u128>, MppError>> + Send {
        self.inner.payment_fee(challenge)
    }

    fn stream_event_for(
        &self,
        paid: (&str, &str),
        client: &reqwest::Client,
        url: &str,
        name: &str,
        data: &str,
    ) -> Option<PaymentEventFuture> {
        if !self.limits.is_empty() {
            return None;
        }
        self.inner.stream_event_for(paid, client, url, name, data)
    }

    fn stream_event(
        &self,
        client: &reqwest::Client,
        url: &str,
        name: &str,
        data: &str,
    ) -> Option<PaymentEventFuture> {
        // In-stream payments are session vouchers, which limits refuse.
        if !self.limits.is_empty() {
            return None;
        }
        self.inner.stream_event(client, url, name, data)
    }

    fn accept_payment_header(&self) -> Option<String> {
        let header = self.inner.accept_payment_header()?;
        if self.limits.is_empty() {
            return Some(header);
        }
        // Advertise only charges: a wildcard intent narrows to `charge`.
        let pairs = header
            .split(',')
            .filter_map(|entry| {
                let entry = entry.trim();
                let (pair, params) = entry.split_at(entry.find(';').unwrap_or(entry.len()));
                let (method, intent) = pair.trim().split_once('/')?;
                Some((entry, method, intent, params))
            })
            .collect::<Vec<_>>();
        // A method's own charge entry outranks its wildcard, so narrowing the
        // wildcard must not override it (such as a `q=0` opt-out).
        let explicit = |method: &str| {
            pairs.iter().any(|(_, other, intent, _)| {
                intent.eq_ignore_ascii_case(CHARGE_INTENT) && other.eq_ignore_ascii_case(method)
            })
        };
        let entries = pairs
            .iter()
            .filter_map(|&(entry, method, intent, params)| {
                if intent.eq_ignore_ascii_case(CHARGE_INTENT) {
                    Some(entry.to_string())
                } else if intent == "*" && !explicit(method) {
                    Some(format!("{method}/{CHARGE_INTENT}{params}"))
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        (!entries.is_empty()).then(|| entries.join(", "))
    }
}

/// A non-negative decimal integer of at most 78 digits, as atomic amounts are.
fn parse_atomic(value: &str) -> Option<u128> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

/// The lowercase hex digits of `asset` when it is an EVM address: 40 hex
/// digits, with or without a `0x` or `0X` prefix, as the Tempo provider
/// parses addresses. mppx matches only `0x` addresses in any case; the wider
/// match here keeps one cap from being skipped for another spelling the
/// payer accepts.
fn evm_address(asset: &str) -> Option<String> {
    let digits = asset
        .strip_prefix("0x")
        .or_else(|| asset.strip_prefix("0X"))
        .unwrap_or(asset);
    (digits.len() == 40 && digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| digits.to_ascii_lowercase())
}

/// Pays as is: without the `tempo` feature no provider here resumes a
/// payment.
#[cfg(not(feature = "tempo"))]
pub(super) async fn resume_only<F: Future>(payment: F) -> F::Output {
    payment.await
}

/// Pays as is: without the `tempo` feature no provider here pays a Zone
/// withdrawal fee.
#[cfg(not(feature = "tempo"))]
async fn fee_limited<F: Future>(fee: u128, payment: F) -> F::Output {
    let _ = fee;
    payment.await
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
    fn requirement_reads_the_chain_id_as_the_provider_decodes_it() {
        // `4217.0` is the number the Challenge ID binds (its JCS form is
        // `4217`), and the Tempo provider pays on chain 4217.
        let token = "0x20c000000000000000000000b9537d11c60e8b50";
        let mut respelled = charge("5000", token, "0xPayee");
        respelled.request = Base64UrlJson::from_raw(crate::protocol::core::base64url_encode(
            format!(
                r#"{{"amount":"5000","currency":"{token}","methodDetails":{{"chainId":4217.0}},"recipient":"0xPayee"}}"#
            )
            .as_bytes(),
        ));
        let requirement = Requirement::from_challenge(&respelled).unwrap();
        assert_eq!(requirement.network, "eip155:4217");
        let limits = SpendingLimits::new().max_payment([
            AssetLimit::new("tempo", token, 10_000),
            AssetLimit::new("eip155:4217", token, 1000),
        ]);
        assert!(limits.check(&respelled).is_err());
    }

    #[test]
    fn max_payment_bounds_amount_and_asset() {
        let limits = SpendingLimits::new().max_payment([AssetLimit::new("tempo", "USD", 1000)]);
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
    struct Recording {
        paid: Arc<std::sync::Mutex<Vec<String>>>,
        accept: Option<&'static str>,
        /// Pay attempts left that return a Zone withdrawal still settling.
        settling: Arc<std::sync::Mutex<usize>>,
        /// Whether a withdrawal it started is still settling, which any
        /// Challenge resumes.
        outstanding: Arc<std::sync::atomic::AtomicBool>,
    }

    impl PaymentProvider for Recording {
        fn supports(&self, _method: &str, _intent: &str) -> bool {
            true
        }

        async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            self.paid.lock().unwrap().push(challenge.id.clone());
            let mut settling = self.settling.lock().unwrap();
            let pending = *settling > 0;
            self.outstanding
                .store(pending, std::sync::atomic::Ordering::SeqCst);
            if pending {
                *settling -= 1;
                return Err(MppError::ZoneSettlementPending {
                    challenge: Box::new(challenge.clone()),
                    challenge_id: challenge.id.clone(),
                    sender_tag: String::new(),
                    sender_tags: Vec::new(),
                    zone_id: 3,
                });
            }
            Ok(PaymentCredential::new(
                challenge.to_echo(),
                crate::protocol::core::PaymentPayload::hash("0x1"),
            ))
        }

        fn stream_event(
            &self,
            _client: &reqwest::Client,
            _url: &str,
            _name: &str,
            _data: &str,
        ) -> Option<PaymentEventFuture> {
            Some(Box::pin(async { Ok(()) }))
        }

        fn accept_payment_header(&self) -> Option<String> {
            self.accept.map(str::to_string)
        }

        fn resumes_payment(&self, _challenge: &PaymentChallenge) -> bool {
            self.outstanding.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    /// Quotes no fee after `delay`, and pays as [`Recording`].
    #[derive(Clone)]
    struct SlowQuote {
        inner: Recording,
        delay: std::time::Duration,
    }

    impl PaymentProvider for SlowQuote {
        fn supports(&self, method: &str, intent: &str) -> bool {
            self.inner.supports(method, intent)
        }

        async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            self.inner.pay(challenge).await
        }

        async fn payment_fee(
            &self,
            _challenge: &PaymentChallenge,
        ) -> Result<Option<u128>, MppError> {
            tokio::time::sleep(self.delay).await;
            Ok(Some(0))
        }
    }

    #[tokio::test]
    async fn limited_provider_refuses_a_challenge_that_expired_while_its_fee_was_quoted() {
        let inner = Recording::default();
        let (limits, calls) = counting_authorize();
        let provider = LimitedProvider::new(
            SlowQuote {
                inner: inner.clone(),
                delay: std::time::Duration::from_millis(1500),
            },
            limits,
        );
        let mut challenge = charge("999", "USD", "merchant");
        challenge.expires = Some(
            (time::OffsetDateTime::now_utc() + time::Duration::seconds(1))
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap(),
        );
        let error = provider.pay(&challenge).await.unwrap_err();
        assert!(
            error.to_string().contains("challenge has expired"),
            "{error}"
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(inner.paid.lock().unwrap().is_empty());
    }

    fn context() -> PaymentContext {
        PaymentContext {
            url: "https://api.example.com/".parse().unwrap(),
            headers: Default::default(),
            http_client: None,
        }
    }

    fn counting_authorize() -> (SpendingLimits, Arc<std::sync::atomic::AtomicUsize>) {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = calls.clone();
        let limits = SpendingLimits::new()
            .max_payment([AssetLimit::new("tempo", "USD", 1000)])
            .authorize(move |_, _| {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            });
        (limits, calls)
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
        assert!(inner.paid.lock().unwrap().is_empty());
        assert!(provider
            .pay(&charge("1000", "USD", "merchant"))
            .await
            .is_ok());
        assert_eq!(inner.paid.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn limited_provider_selects_charges_and_refuses_the_first_over_its_limits() {
        let limited = LimitedProvider::new(
            Recording {
                accept: Some("tempo/session, tempo/charge;q=0.5, stripe/*;q=0.2"),
                ..Recording::default()
            },
            SpendingLimits::new().max_payment([AssetLimit::new("tempo", "USD", 1000)]),
        );
        assert!(limited.supports("tempo", "charge"));
        assert!(!limited.supports("tempo", "session"));
        assert_eq!(
            limited.accept_payment_header().as_deref(),
            Some("tempo/charge;q=0.5, stripe/charge;q=0.2")
        );

        let session = challenge(
            "session",
            serde_json::json!({ "amount": "1", "currency": "USD" }),
        );
        let over = charge("5000", "USD", "merchant");
        let unlisted = charge("1", "EUR", "merchant");
        let mut first = charge("1000", "USD", "merchant");
        first.id = "first".into();
        let mut second = charge("10", "USD", "merchant");
        second.id = "second".into();
        let offers = [&session, &over, &unlisted, &first, &second];
        // The first charge is selected whatever the limits, as mppx does,
        // and refused rather than paying a later offer the limits allow.
        let selected = limited.select_challenge(&offers).unwrap();
        assert!(std::ptr::eq(selected, &over));
        let refused = limited
            .prepare_http_payment_challenge(selected, context())
            .await
            .unwrap_err();
        assert!(refused.to_string().contains("exceeds the limit of 1000"));
        assert!(limited.pay(selected).await.is_err());
        assert!(limited.inner().paid.lock().unwrap().is_empty());
        let selected = limited
            .select_challenge(&[&session, &unlisted, &first])
            .unwrap();
        assert!(std::ptr::eq(selected, &unlisted));
        assert!(limited.pay(selected).await.is_err());
        assert!(limited.inner().paid.lock().unwrap().is_empty());
        assert_eq!(
            limited
                .select_challenge(&[&session, &first, &over])
                .map(|c| c.id.as_str()),
            Some("first")
        );
        assert!(limited.select_challenge(&[&session]).is_none());

        // Without limits the wrapper changes nothing.
        let open = LimitedProvider::new(
            Recording {
                accept: Some("tempo/session"),
                ..Recording::default()
            },
            SpendingLimits::new(),
        );
        assert!(open.supports("tempo", "session"));
        assert_eq!(
            open.accept_payment_header().as_deref(),
            Some("tempo/session")
        );
        assert_eq!(
            open.select_challenge(&offers).map(|c| c.intent.as_str()),
            Some("session")
        );
    }

    #[tokio::test]
    async fn limited_provider_refuses_stream_vouchers() {
        let client = reqwest::Client::new();
        let limited = LimitedProvider::new(
            Recording::default(),
            SpendingLimits::new().authorize(|_, _| Ok(())),
        );
        assert!(limited
            .stream_event(
                &client,
                "https://api.example.com/",
                "payment-need-voucher",
                "{}"
            )
            .is_none());
        let open = LimitedProvider::new(Recording::default(), SpendingLimits::new());
        assert!(open
            .stream_event(
                &client,
                "https://api.example.com/",
                "payment-need-voucher",
                "{}"
            )
            .is_some());
    }

    thread_local! {
        /// How many times this thread normalized a Challenge's request.
        pub(super) static NORMALIZED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[tokio::test]
    async fn selecting_preparing_and_paying_normalize_each_offer_once() {
        let limited = LimitedProvider::new(
            Recording::default(),
            SpendingLimits::new().max_payment([AssetLimit::new("tempo", "USD", 1000)]),
        );
        let offers = [
            charge("1000", "USD", "merchant"),
            charge("5000", "USD", "merchant"),
        ];
        NORMALIZED.with(|count| count.set(0));
        let selected = limited
            .select_challenge(&offers.iter().collect::<Vec<_>>())
            .unwrap();
        assert!(std::ptr::eq(selected, &offers[0]));
        let prepared = limited
            .prepare_http_payment_challenge(selected, context())
            .await
            .unwrap()
            .unwrap();
        // The flow selects the prepared Challenge again before paying it.
        assert!(limited.select_challenge(&[&prepared]).is_some());
        limited
            .pay_with_context(&prepared, context())
            .await
            .unwrap();
        assert_eq!(NORMALIZED.with(std::cell::Cell::get), offers.len());

        // Other terms are normalized and checked again.
        assert!(limited
            .pay_with_context(&offers[1], context())
            .await
            .is_err());
        assert_eq!(NORMALIZED.with(std::cell::Cell::get), offers.len() + 1);
    }

    #[tokio::test]
    async fn authorize_runs_once_per_payment() {
        use std::sync::atomic::Ordering;
        let (limits, calls) = counting_authorize();
        let inner = Recording::default();
        let limited = LimitedProvider::new(inner.clone(), limits);
        let paid = charge("1000", "USD", "merchant");

        // Preparation checks the bounds but leaves authorize to the payment.
        let prepared = limited
            .prepare_http_payment_challenge(&paid, context())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(limited
            .prepare_http_payment_challenge(&charge("5000", "USD", "merchant"), context())
            .await
            .is_err());
        assert!(limited
            .prepare_application_websocket_challenge(&charge("5000", "USD", "merchant"), context())
            .await
            .is_err());
        limited
            .pay_with_context(&prepared, context())
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // A Challenge other than the prepared one is still checked before paying.
        assert!(limited
            .pay_with_context(&charge("5000", "USD", "merchant"), context())
            .await
            .is_err());
        assert_eq!(inner.paid.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn settling_zone_withdrawal_resumes_without_authorizing_again() {
        use std::sync::atomic::Ordering;
        let (limits, calls) = counting_authorize();
        let inner = Recording {
            settling: Arc::new(std::sync::Mutex::new(2)),
            ..Recording::default()
        };
        let limited = LimitedProvider::new(inner.clone(), limits);
        let paid = charge("1000", "USD", "merchant");
        crate::client::resume_pending_settlement(3, || limited.pay_with_context(&paid, context()))
            .await
            .unwrap();
        assert_eq!(inner.paid.lock().unwrap().len(), 3);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // The next payment of a settled Challenge is authorized again.
        limited.pay_with_context(&paid, context()).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn resumed_payment_skips_the_checks_under_a_new_or_expired_challenge() {
        use std::sync::atomic::Ordering;
        let (limits, calls) = counting_authorize();
        let inner = Recording {
            settling: Arc::new(std::sync::Mutex::new(1)),
            ..Recording::default()
        };
        let limited = LimitedProvider::new(inner.clone(), limits);
        let first = charge("1000", "USD", "merchant");
        assert!(matches!(
            limited.pay_with_context(&first, context()).await,
            Err(MppError::ZoneSettlementPending { .. })
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // A new Challenge for the same terms, past its expiry, still resumes
        // the payment without authorizing it again.
        let mut fresh = charge("1000", "USD", "merchant");
        fresh.id = "fresh".into();
        fresh.expires = Some("2000-01-01T00:00:00Z".into());
        let offers = [&fresh];
        assert_eq!(
            limited.select_challenge(&offers).map(|c| c.id.as_str()),
            Some("fresh")
        );
        limited.pay_with_context(&fresh, context()).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(inner.paid.lock().unwrap().len(), 2);

        // With nothing left to resume, it is checked again.
        assert!(limited.pay_with_context(&fresh, context()).await.is_err());
        assert_eq!(inner.paid.lock().unwrap().len(), 2);
    }

    #[test]
    fn wildcard_narrowing_keeps_an_explicit_charge_opt_out() {
        let limited = LimitedProvider::new(
            Recording {
                accept: Some("tempo/*;q=1, TEMPO/charge;q=0, stripe/*;q=0.5"),
                ..Recording::default()
            },
            SpendingLimits::new().authorize(|_, _| Ok(())),
        );
        assert_eq!(
            limited.accept_payment_header().as_deref(),
            Some("TEMPO/charge;q=0, stripe/charge;q=0.5")
        );
    }

    #[test]
    fn addresses_match_without_0x_and_the_lowest_cap_applies() {
        let limits = SpendingLimits::new().max_payment([
            AssetLimit::new("tempo", "0x20c000000000000000000000b9537d11c60e8b50", 1000),
            AssetLimit::new("tempo", "20C000000000000000000000B9537D11C60E8B50", 10),
        ]);
        assert!(limits
            .check(&charge(
                "10",
                "20c000000000000000000000b9537d11c60e8b50",
                "merchant"
            ))
            .is_ok());
        let error = limits
            .check(&charge(
                "11",
                "0x20c000000000000000000000b9537d11c60e8b50",
                "merchant",
            ))
            .unwrap_err();
        assert!(
            error.to_string().contains("exceeds the limit of 10"),
            "{error}"
        );
    }

    #[test]
    fn a_0x_cap_applies_to_a_0x_upper_prefixed_charge() {
        let limits = SpendingLimits::new().max_payment([
            AssetLimit::new("tempo", "0X20C000000000000000000000B9537D11C60E8B50", 1000),
            AssetLimit::new("tempo", "0x20c000000000000000000000b9537d11c60e8b50", 10),
        ]);
        assert!(limits
            .check(&charge(
                "10",
                "0X20C000000000000000000000B9537D11C60E8B50",
                "merchant"
            ))
            .is_ok());
        let error = limits
            .check(&charge(
                "11",
                "0X20C000000000000000000000B9537D11C60E8B50",
                "merchant",
            ))
            .unwrap_err();
        assert!(
            error.to_string().contains("exceeds the limit of 10"),
            "{error}"
        );
    }

    #[test]
    fn stripe_requirement_ignores_chain_and_splits() {
        let stripe = PaymentChallenge::new(
            "limit-id",
            "api.example.com",
            "stripe",
            "charge",
            Base64UrlJson::from_value(&serde_json::json!({
                "amount": "100",
                "currency": "usd",
                "methodDetails": {
                    "chainId": 4217,
                    "networkId": "profile_merchant",
                    "splits": [{ "recipient": "other", "amount": "90" }]
                }
            }))
            .unwrap(),
        );
        let requirement = Requirement::from_challenge(&stripe).unwrap();
        assert_eq!(requirement.network, "stripe");
        assert_eq!(requirement.recipient.as_deref(), Some("profile_merchant"));
        assert!(requirement.splits.is_empty());
        let limits = SpendingLimits::new().max_payment([AssetLimit::new("stripe", "USD", 100)]);
        assert!(limits.check(&stripe).is_ok());
    }

    #[test]
    fn checks_match_intent_and_addresses_in_any_case_and_refuse_expired() {
        let limits = SpendingLimits::new().max_payment([
            AssetLimit::new("tempo", "0x20c000000000000000000000b9537d11c60e8b50", 1000),
            AssetLimit::new("tempo", "Points", 1000),
        ]);
        let mut upper = charge(
            "1000",
            "0x20C000000000000000000000B9537D11C60E8B50",
            "merchant",
        );
        upper.intent = "CHARGE".into();
        assert!(limits.check(&upper).is_ok());
        assert!(limits.check(&charge("1", "Points", "merchant")).is_ok());
        assert!(limits.check(&charge("1", "POINTS", "merchant")).is_err());

        let mut expired = charge("1", "Points", "merchant");
        expired.expires = Some("2000-01-01T00:00:00Z".into());
        assert!(limits.check(&expired).is_err());
    }

    #[test]
    fn requirement_refuses_method_details_that_are_not_an_object() {
        let token = "0x20c000000000000000000000b9537d11c60e8b50";
        let with_details = |details: serde_json::Value| {
            challenge(
                "charge",
                serde_json::json!({
                    "amount": "1000",
                    "currency": token,
                    "recipient": "0xPayee",
                    "methodDetails": details
                }),
            )
        };
        // The Tempo provider reads an array positionally, so its fourth item
        // would be paid as splits the requirement never saw.
        let positional = with_details(serde_json::json!([
            null,
            null,
            null,
            [{ "amount": "300", "recipient": "0x1111111111111111111111111111111111111111" }],
            null
        ]));
        assert!(Requirement::from_challenge(&positional).is_err());
        assert!(Requirement::from_challenge(&with_details(serde_json::json!("x"))).is_err());
        let limits = SpendingLimits::new().max_payment([AssetLimit::new("tempo", token, 1000)]);
        assert!(limits.check(&positional).is_err());

        // `null` reads as no details, as the provider reads it.
        let none = Requirement::from_challenge(&with_details(serde_json::Value::Null)).unwrap();
        assert_eq!(none.network, "tempo");
        assert!(none.splits.is_empty());
    }
}
