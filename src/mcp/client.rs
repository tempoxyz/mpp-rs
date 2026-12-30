//! Automatic client-side payments for MCP tool calls.
//!
//! [`McpClient`] owns the payment retry and provider lifecycle while
//! [`ToolCaller`] adapts a concrete MCP SDK. The wrapper deliberately knows
//! nothing about one SDK's request, result, or error types.

use std::{future::Future, pin::pin, sync::Mutex};

use time::OffsetDateTime;

use thiserror::Error;

pub use super::PaymentAnswer;
pub use crate::client::PendingPayment;
use crate::{
    client::{
        challenge_selection::{
            expired_payment_error, select_supported_challenge, ChallengeSelectionError,
        },
        on_challenge::{approve, ChallengeDecision, OnChallenge},
        payment_lifecycle::{Event, PaymentLifecycle, ProblemKind, Reason},
        ManagementFuture, ManagementTransport, PaymentContext, PaymentProvider,
    },
    error::{PaymentLimit, PaymentLimitReason, SentCredential},
    protocol::core::challenge::{constant_time_eq, PaymentTerms},
    MppError, PaymentChallenge, PaymentCredential, Receipt,
};

/// Adapts one concrete MCP SDK's tool-call boundary.
///
/// Implementations identify payment challenges in both JSON-RPC errors and
/// successful tool results, attach a typed credential to request metadata,
/// and distinguish definitive server rejection from ambiguous delivery
/// failure. Ambiguous failures are never rolled back.
pub trait ToolCaller: Send + Sync {
    /// SDK-specific tool-call parameters.
    type Params: Clone + Send;
    /// SDK-specific successful tool result.
    type Output: Send;
    /// SDK-specific tool-call error.
    type Error: Send;

    /// Calls one MCP tool exactly once.
    fn call_tool(
        &self,
        params: Self::Params,
    ) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send;

    /// Extracts valid payment challenges from a JSON-RPC error.
    ///
    /// Both payment-required (`-32042`) and verification-failed (`-32043`)
    /// errors carry challenges; see [`is_payment_required`](super::is_payment_required).
    fn payment_challenges_from_error(&self, error: &Self::Error) -> Option<Vec<PaymentChallenge>>;

    /// Extracts valid payment challenges from tool-result metadata.
    fn payment_challenges_from_output(
        &self,
        _output: &Self::Output,
    ) -> Option<Vec<PaymentChallenge>> {
        None
    }

    /// Extracts the payment receipt from tool-result metadata, such as
    /// [`extract_receipt`](super::extract_receipt) of its `_meta`.
    ///
    /// Session providers learn what each call charged from it, and session
    /// management calls (top-ups and closes) return it.
    fn receipt_from_output(&self, _output: &Self::Output) -> Option<Receipt> {
        None
    }

    /// Adds a payment credential to the outgoing request metadata.
    fn attach_credential(
        &self,
        params: &mut Self::Params,
        credential: &PaymentCredential,
    ) -> Result<(), MppError>;

    /// Returns whether the server definitively rejected the paid retry.
    ///
    /// Transport errors and cancellation must return `false`: the server may
    /// have accepted the credential even when the response was lost.
    fn is_definitive_error(&self, _error: &Self::Error) -> bool {
        false
    }

    /// Classifies a JSON-RPC error answering a tool call, such as
    /// [`error_payment_answer`](super::error_payment_answer) of its error
    /// object when it carries payment challenges.
    ///
    /// Only [`PaymentAnswer::PaymentRequired`] and
    /// [`PaymentAnswer::CredentialFailed`] start a payment round, or
    /// [`PaymentAnswer::InvalidChallenge`] and [`PaymentAnswer::Reverted`]
    /// before a Credential was sent. After a paid call, `Reverted` ends the
    /// call and rolls the payment back, and `InvalidChallenge` and
    /// [`PaymentAnswer::ServerError`] end
    /// the call without rolling the payment back, as the HTTP client treats a
    /// 5xx response, since the payment may have settled. Defaults to payment
    /// required whenever the error carries challenges, which cannot tell
    /// `InvalidChallenge` or `CredentialFailed` apart: override it to report
    /// the error's problem.
    fn payment_answer_from_error(&self, error: &Self::Error) -> Option<PaymentAnswer> {
        self.payment_challenges_from_error(error)
            .map(|_| PaymentAnswer::PaymentRequired)
    }

    /// Classifies a tool result's payment requirement like
    /// [`payment_answer_from_error`](Self::payment_answer_from_error), such as
    /// [`result_payment_answer`](super::result_payment_answer) of its `_meta`.
    /// Defaults to payment required whenever the result carries challenges.
    fn payment_answer_from_output(&self, output: &Self::Output) -> Option<PaymentAnswer> {
        self.payment_challenges_from_output(output)
            .map(|_| PaymentAnswer::PaymentRequired)
    }
}

/// Failure from an automatic paid MCP tool call.
#[derive(Debug, Error)]
pub enum McpClientError<E> {
    /// The underlying MCP SDK failed.
    #[error("MCP tool call failed: {0}")]
    Transport(E),
    /// Payment challenge selection, credential creation, or reconciliation failed.
    /// The `MppError` is this error's source, so [`crate::error::code`] finds it.
    #[error("{0}")]
    Payment(#[from] MppError),
}

/// Provider-backed payment preparation for an MCP transport.
///
/// This lower-level API lets an MCP SDK adapter own its native request and
/// retry types while MPP owns challenge selection and payment lifecycle.
#[derive(Clone)]
pub struct McpPayment<P> {
    provider: P,
    context: PaymentContext,
    require_https: bool,
    on_challenge: Option<OnChallenge>,
}

impl<P> McpPayment<P> {
    /// Creates payment state for one MCP resource.
    pub fn new(provider: P, context: PaymentContext) -> Self {
        Self {
            provider,
            context,
            require_https: crate::https::required(),
            on_challenge: None,
        }
    }

    /// Sets the callback that decides whether to pay each selected Challenge,
    /// as mppx's `onChallenge`. It runs before the provider is asked to pay.
    ///
    /// [`ChallengeDecision::Allow`] pays as usual.
    /// [`ChallengeDecision::Decline`] pays nothing and fails with
    /// [`MppError::PaymentDeclined`]; an error pays nothing and fails with
    /// [`MppError::OnChallengeFailed`]. Neither tries another offer. It is not
    /// asked about a Credential sent again, or a payment the provider resumes
    /// ([`PaymentProvider::resumes_payment`]), whose funds already moved.
    /// Replaces a callback set before.
    pub fn with_on_challenge<F, Fut>(mut self, callback: F) -> Self
    where
        F: Fn(PaymentChallenge) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<ChallengeDecision, Box<dyn std::error::Error + Send + Sync>>>
            + Send
            + 'static,
    {
        self.on_challenge = Some(OnChallenge::new(callback));
        self
    }

    /// Turns HTTPS-only mode on or off. When on, no Challenge is paid for a
    /// resource whose context URL is a plain `http:` URL outside loopback, and
    /// an error is returned before anything is signed. Defaults to the
    /// `MPP_REQUIRE_HTTPS` environment variable; see [`crate::https`].
    pub fn with_require_https(mut self, enabled: bool) -> Self {
        self.require_https = enabled;
        self
    }

    /// The error message for a resource HTTPS-only mode refuses, or `None`
    /// when credentials may be sent to it.
    fn https_refusal(&self) -> Option<String> {
        let url = &self.context.url;
        (self.require_https && !crate::https::allows_url(url.scheme(), url.host_str())).then(|| {
            format!(
                "Refusing to send a payment credential to {}: HTTPS is required.",
                url.origin().ascii_serialization()
            )
        })
    }

    /// Returns the payment provider.
    pub fn provider(&self) -> &P {
        &self.provider
    }

    /// Returns the challenged resource context.
    pub fn context(&self) -> &PaymentContext {
        &self.context
    }
}

impl<P> McpPayment<P>
where
    P: PaymentProvider,
{
    /// Selects and pays one supported challenge: the best-ranked by the
    /// caller's or provider's preferences.
    ///
    /// As in mppx, a failure to pay it is returned as is, without paying
    /// another offer: a failed payment cannot always prove no funds moved,
    /// so a second offer could pay twice.
    ///
    /// Returns `Ok(None)` when the provider supports none of the challenges,
    /// so the caller can preserve the original MCP result or error.
    pub async fn prepare(
        &self,
        challenges: &[PaymentChallenge],
    ) -> Result<Option<PendingPayment<P>>, MppError> {
        self.prepare_inner(challenges, None).await
    }

    /// Selects and pays one supported challenge like [`prepare`](Self::prepare),
    /// sending any management credential the payment needs first, such as a
    /// session top-up when the channel's deposit does not cover the call,
    /// through `management`, for example an [`McpManagement`] for the same
    /// tool call.
    pub async fn prepare_with_management(
        &self,
        challenges: &[PaymentChallenge],
        management: &dyn ManagementTransport,
    ) -> Result<Option<PendingPayment<P>>, MppError> {
        self.prepare_inner(challenges, Some(management)).await
    }

    /// Records the receipt of a paid call that accepted `challenge`'s credential
    /// and returns what it charged when the provider tracks it, such as the
    /// change in a session channel's `spent`.
    pub fn record_receipt(&self, challenge: &PaymentChallenge, receipt: &Receipt) -> Option<u128> {
        self.provider
            .record_receipt(&self.context, challenge, receipt)
    }

    async fn prepare_inner(
        &self,
        challenges: &[PaymentChallenge],
        management: Option<&dyn ManagementTransport>,
    ) -> Result<Option<PendingPayment<P>>, MppError> {
        // The adapter sends the Credential and owns any retry, so this is one
        // round of its own.
        let mut lifecycle = PaymentLifecycle::new(false, 1);
        lifecycle.dispatch(Event::Challenge {
            problem: None,
            broadcast: false,
        })?;
        match self.select(challenges)? {
            Some(challenge) => {
                lifecycle.dispatch(select_event(&challenge, false))?;
                self.pay(&mut lifecycle, challenge, management)
                    .await
                    .map(Some)
            }
            None => Ok(None),
        }
    }

    /// Selects the best-ranked supported challenge, refusing an expired one
    /// or a Tempo proof for another realm. Returns `Ok(None)` when the
    /// provider supports none of them.
    fn select(
        &self,
        challenges: &[PaymentChallenge],
    ) -> Result<Option<PaymentChallenge>, MppError> {
        // Refused before a Challenge is selected, so nothing is signed, as
        // the HTTP client does in HTTPS-only mode.
        if let Some(refusal) = self.https_refusal() {
            return Err(MppError::Http(refusal));
        }
        let mut preferences = self.context.headers.get_all("accept-payment").iter();
        let first = preferences.next();
        if preferences.next().is_some() {
            return Ok(None);
        }
        let ranking = if let Some(header) = first {
            let value = header.to_str().map_err(|_| {
                MppError::InvalidConfig("invalid caller Accept-Payment header".into())
            })?;
            if value.split(',').all(|part| part.trim().is_empty()) {
                return Ok(None);
            }
            crate::protocol::core::accept_payment::parse(value).map_err(|_| {
                MppError::InvalidConfig("invalid caller Accept-Payment header".into())
            })?;
            Some(value.to_owned())
        } else {
            self.provider.accept_payment_header()
        };
        // As mppx does, pay only the best-ranked offer and return its error
        // as is: trying another offer after a failure could pay twice.
        let challenge = match select_supported_challenge(
            challenges,
            ranking.as_deref(),
            |challenge| {
                self.provider
                    .supports(challenge.method.as_str(), challenge.intent.as_str())
            },
            |candidates| self.provider.select_challenge(candidates),
        ) {
            Ok(challenge) => challenge.clone(),
            Err(ChallengeSelectionError::Expired(challenge)) => {
                return Err(expired_payment_error(&challenge));
            }
            Err(ChallengeSelectionError::NoSupportedChallenge(_)) => return Ok(None),
        };

        if crate::client::is_cross_realm_proof_with_trust(
            &challenge,
            &self.context.url,
            &self.context.headers,
            self.provider.trusted_tempo_proof_realm(&self.context.url),
        ) {
            return Err(MppError::InvalidConfig(
                "refusing to sign a Tempo proof or session payment for a different HTTP realm"
                    .into(),
            ));
        }
        Ok(Some(challenge))
    }

    /// Creates a credential for a challenge [`select`](Self::select) chose, once
    /// the caller's `on_challenge` callback and `lifecycle` allow the client its own.
    async fn pay(
        &self,
        lifecycle: &mut PaymentLifecycle,
        challenge: PaymentChallenge,
        management: Option<&dyn ManagementTransport>,
    ) -> Result<PendingPayment<P>, MppError> {
        let callback = self.on_challenge.as_ref();
        let approval = approve(callback, &self.provider, lifecycle, &challenge)
            .await?
            .ok_or(MppError::PaymentDeclined)?;
        lifecycle.dispatch(Event::Create)?;
        // A Zone withdrawal still settling is resumed for this challenge,
        // not paid again.
        let credential = approval
            .run(pin!(crate::client::resume_pending_settlement(
                crate::client::DEFAULT_MAX_PAYMENT_RETRIES,
                || async {
                    match management {
                        Some(management) => {
                            self.provider
                                .pay_with_management(&challenge, self.context.clone(), management)
                                .await
                        }
                        None => {
                            self.provider
                                .pay_with_context(&challenge, self.context.clone())
                                .await
                        }
                    }
                },
            )))
            .await?;
        Ok(PendingPayment::new(
            self.provider.clone(),
            challenge,
            credential,
        ))
    }
}

/// Sends session management credentials as a repeat of one MCP tool call,
/// with the credential in its `_meta`, as MPP servers on MCP accept them.
///
/// The server answers a top-up or close with a result carrying only its
/// receipt; a result asking for payment again rejects the credential.
pub struct McpManagement<'a, C: ToolCaller> {
    caller: &'a C,
    params: Mutex<C::Params>,
    // Set when HTTPS-only mode refuses the resource: nothing is sent.
    refusal: Option<String>,
}

impl<'a, C: ToolCaller> McpManagement<'a, C> {
    /// Sends management credentials through `caller` as `params` with the
    /// credential attached.
    pub fn new(caller: &'a C, params: C::Params) -> Self {
        Self {
            caller,
            params: Mutex::new(params),
            refusal: None,
        }
    }
}

impl<C: ToolCaller> ManagementTransport for McpManagement<'_, C> {
    fn send<'b>(
        &'b self,
        _challenge: &'b PaymentChallenge,
        credential: &'b PaymentCredential,
    ) -> ManagementFuture<'b> {
        Box::pin(async move {
            if let Some(refusal) = &self.refusal {
                // Refused before sending, so the credential never leaves.
                return Err(MppError::InvalidConfig(refusal.clone()));
            }
            let mut params = self.params.lock().unwrap().clone();
            self.caller.attach_credential(&mut params, credential)?;
            let output = self.caller.call_tool(params).await.map_err(|error| {
                // Only a definitive rejection (-32042 or -32043, as reported by
                // is_definitive_error) means the credential was refused. Other
                // errors, even ones carrying challenges such as -32603
                // internal-payment-error after a broadcast, leave the top-up
                // outcome unknown.
                if self.caller.is_definitive_error(&error) {
                    MppError::InvalidConfig(
                        "the MCP server rejected the payment management credential".to_owned(),
                    )
                } else {
                    MppError::Http("MCP payment management call failed".to_owned())
                }
            })?;
            if self
                .caller
                .payment_challenges_from_output(&output)
                .is_some()
            {
                return Err(MppError::InvalidConfig(
                    "the MCP server rejected the payment management credential".to_owned(),
                ));
            }
            Ok(self.caller.receipt_from_output(&output))
        })
    }
}

/// Limits on the payments of one tool call, as mppx's `maxPayments` and
/// `maxResends`, counted afresh for each call.
///
/// A call that would go over one fails with [`MppError::PaymentLimitExceeded`],
/// before the `on_challenge` callback runs or a Credential is created or sent.
/// The cap of [`DEFAULT_MAX_PAYMENT_RETRIES`](crate::client::DEFAULT_MAX_PAYMENT_RETRIES)
/// Credentials sent per call still applies. A limit left `None` is not checked.
///
/// While either is set, a charge Challenge offered again with an answer saying
/// that its Credential failed ([`PaymentAnswer::CredentialFailed`]) is paid
/// anew instead of getting the same Credential again, unless the payment is
/// already on chain. Any other answer gets the same Credential again, as does a
/// failure with a `retryAfter` delay, which servers of this SDK send for a payment
/// still settling. One reported as failed without it is paid again: with
/// `max_payments` 1 the call ends instead.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CallLimits {
    /// The most new Credentials one tool call may create, whatever they pay: a
    /// zero-amount proof counts. `0` pays nothing.
    pub max_payments: Option<usize>,
    /// The most times one tool call may send its last Credential again, for
    /// the same Challenge. `0` sends each Credential once.
    pub max_resends: Option<usize>,
}

impl CallLimits {
    /// Sets [`max_payments`](Self::max_payments).
    pub fn with_max_payments(mut self, max_payments: usize) -> Self {
        self.max_payments = Some(max_payments);
        self
    }

    /// Sets [`max_resends`](Self::max_resends).
    pub fn with_max_resends(mut self, max_resends: usize) -> Self {
        self.max_resends = Some(max_resends);
        self
    }

    /// These limits, with those left unset taken from `defaults`.
    fn or(self, defaults: Self) -> Self {
        Self {
            max_payments: self.max_payments.or(defaults.max_payments),
            max_resends: self.max_resends.or(defaults.max_resends),
        }
    }

    fn is_set(&self) -> bool {
        self.max_payments.is_some() || self.max_resends.is_some()
    }
}

/// An MCP tool caller wrapped with automatic MPP payment handling.
#[derive(Clone)]
pub struct McpClient<C, P> {
    caller: C,
    payment: McpPayment<P>,
    limits: CallLimits,
}

/// Wraps an MCP SDK adapter with automatic MPP payment handling.
pub fn wrap<C, P>(caller: C, provider: P, context: PaymentContext) -> McpClient<C, P> {
    McpClient::new(caller, provider, context)
}

impl<C, P> McpClient<C, P> {
    /// Wraps an MCP SDK adapter with the supplied payment provider and resource context.
    pub fn new(caller: C, provider: P, context: PaymentContext) -> Self {
        Self {
            caller,
            payment: McpPayment::new(provider, context),
            limits: CallLimits::default(),
        }
    }

    /// Sets the most new Credentials one tool call may create, as mppx's
    /// `maxPayments`. See [`CallLimits`].
    pub fn with_max_payments(mut self, max_payments: usize) -> Self {
        self.limits = self.limits.with_max_payments(max_payments);
        self
    }

    /// Sets the most times one tool call may send a Credential again, as
    /// mppx's `maxResends`. See [`CallLimits`].
    pub fn with_max_resends(mut self, max_resends: usize) -> Self {
        self.limits = self.limits.with_max_resends(max_resends);
        self
    }

    /// Turns HTTPS-only mode on or off, as
    /// [`McpPayment::with_require_https`] does. Defaults to the
    /// `MPP_REQUIRE_HTTPS` environment variable; see [`crate::https`].
    pub fn with_require_https(mut self, enabled: bool) -> Self {
        self.payment = self.payment.with_require_https(enabled);
        self
    }

    /// Sets the callback that decides whether to pay each selected Challenge,
    /// as mppx's `onChallenge`. See [`McpPayment::with_on_challenge`].
    pub fn with_on_challenge<F, Fut>(mut self, callback: F) -> Self
    where
        F: Fn(PaymentChallenge) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<ChallengeDecision, Box<dyn std::error::Error + Send + Sync>>>
            + Send
            + 'static,
    {
        self.payment = self.payment.with_on_challenge(callback);
        self
    }

    /// Returns the wrapped MCP SDK adapter.
    pub fn caller(&self) -> &C {
        &self.caller
    }

    /// Consumes the wrapper and returns the MCP SDK adapter.
    pub fn into_caller(self) -> C {
        self.caller
    }

    /// Sends session management credentials as `params`, a call of a paid
    /// tool, for example to close a session channel with
    /// [`TempoSessionProvider::close_with`](crate::client::TempoSessionProvider::close_with).
    /// In HTTPS-only mode it sends nothing for a plain `http:` resource
    /// outside loopback, as [`call_tool`](Self::call_tool) pays nothing.
    pub fn management(&self, params: C::Params) -> McpManagement<'_, C>
    where
        C: ToolCaller,
    {
        McpManagement {
            refusal: self.payment.https_refusal(),
            ..McpManagement::new(&self.caller, params)
        }
    }
}

impl<C, P> McpClient<C, P>
where
    C: ToolCaller,
    P: PaymentProvider,
{
    /// Calls a tool, satisfying MCP payment challenges when necessary.
    ///
    /// Free calls pass through unchanged. A supported, unexpired challenge is
    /// paid and the exact request is retried with its credential in `_meta`.
    /// A session channel whose deposit does not cover the call is topped up
    /// first by the same call carrying the top-up credential. Successful
    /// retries record their receipt and commit provider state. Definitive
    /// rejection rolls it back; cancellation and transport ambiguity invoke
    /// only the provider's synchronous abandonment hook.
    ///
    /// As mppx's client does, a paid retry answered with a new challenge,
    /// such as a server that refuses a zero-amount proof and then offers only
    /// its real charge, starts another round, up to
    /// [`DEFAULT_MAX_PAYMENT_RETRIES`](crate::client::DEFAULT_MAX_PAYMENT_RETRIES)
    /// Credentials sent. Each round selects and checks its challenge like the
    /// first. A session Credential answered with a new challenge ends the call
    /// with that answer instead, or with
    /// [`MppError::SessionPaymentOutcomeUnknown`] when it opens a channel and
    /// the answer does not acknowledge the open, which is then kept.
    /// A Challenge offered again gets the same Credential resent, never a new
    /// payment, except after a failed Credential in a call with [`CallLimits`].
    /// One offered again with other terms, such as another amount, is
    /// neither paid nor answered with the Credential, which pays the terms it
    /// was created for: the call fails with [`MppError::InvalidChallenge`]
    /// naming it, or with [`MppError::PaymentOutcomeUnknown`] when the
    /// Credential's payment was already on chain. Only a payment requirement
    /// starts a round ([`ToolCaller::payment_answer_from_output`]): any other
    /// answer, one without a challenge the provider can pay, or a refused
    /// Credential whose payment already settled ends the call with the server's
    /// answer. A server failure may have settled the payment, so it is neither
    /// rolled back nor committed. So may a payment whose Credential is answered
    /// with `invalid-challenge`: whatever Challenge comes with it, the call pays
    /// nothing more and fails with [`MppError::UnknownPaymentOutcome`] naming
    /// the paid Challenge, or [`MppError::PaymentOutcomeUnknown`] when the
    /// Credential's payment was already on chain. A session Credential ends the
    /// call as for a new challenge.
    ///
    /// Limits set with [`with_max_payments`](Self::with_max_payments) and
    /// [`with_max_resends`](Self::with_max_resends) apply; override them for
    /// one call with [`call_tool_with_limits`](Self::call_tool_with_limits).
    pub async fn call_tool(
        &self,
        params: C::Params,
    ) -> Result<C::Output, McpClientError<C::Error>> {
        self.call_tool_with_limits(params, CallLimits::default())
            .await
    }

    /// Calls a tool like [`call_tool`](Self::call_tool), with `limits` for
    /// this call. A limit it leaves unset is the client's.
    ///
    /// ```ignore
    /// let client = McpClient::new(caller, provider, context)
    ///     .with_max_payments(1)
    ///     .with_max_resends(1);
    /// client.call_tool(params.clone()).await?;
    /// // This call may pay twice.
    /// client
    ///     .call_tool_with_limits(params, CallLimits::default().with_max_payments(2))
    ///     .await?;
    /// ```
    pub async fn call_tool_with_limits(
        &self,
        params: C::Params,
        limits: CallLimits,
    ) -> Result<C::Output, McpClientError<C::Error>> {
        let limits = limits.or(self.limits);
        let mut response = self.caller.call_tool(params.clone()).await;
        // A reverted transaction answering a call this client paid nothing
        // for, such as one carrying the caller's own Credential, fails like
        // any Credential: as the HTTP client does, a fresh Challenge is paid.
        let mut answer = self.payment_answer(&response).map(|answer| match answer {
            PaymentAnswer::Reverted => PaymentAnswer::CredentialFailed,
            answer => answer,
        });
        // Only a payment requirement (HTTP 402) starts a payment round.
        if !matches!(
            answer,
            Some(
                PaymentAnswer::PaymentRequired
                    | PaymentAnswer::CredentialFailed
                    | PaymentAnswer::InvalidChallenge
            )
        ) {
            return response.map_err(McpClientError::Transport);
        }
        // Decides which Challenge may be paid and when a Credential may be
        // created or sent again, as mppx's `PaymentLifecycle`.
        let mut lifecycle =
            PaymentLifecycle::new(false, crate::client::DEFAULT_MAX_PAYMENT_RETRIES);
        // The last credential sent, answered by another payment requirement.
        let mut previous: Option<PendingPayment<P>> = None;
        // What this call counts against its limits, and the Credential it sent
        // last, for the error that ends it over one.
        let mut payments = 0;
        let mut resends = 0;
        let mut last_sent: Option<PaymentCredential> = None;
        loop {
            let invalid = answer == Some(PaymentAnswer::InvalidChallenge);
            let ended = lifecycle
                .dispatch(Event::Challenge {
                    problem: invalid.then_some(ProblemKind::InvalidChallenge),
                    broadcast: false,
                })
                .map_err(MppError::from)?
                .reason;
            let challenges = match &response {
                Ok(output) => self.caller.payment_challenges_from_output(output),
                Err(error) => self.caller.payment_challenges_from_error(error),
            }
            .unwrap_or_default();
            // invalid-challenge answering a Credential, on the last round too,
            // can mean its payment settled: as mppx does, nothing more is paid.
            if let Some(previous) = previous.take_if(|_| invalid) {
                if previous.challenge().intent.as_str() == "session" {
                    end_session(previous, &challenges).await?;
                    return response.map_err(McpClientError::Transport);
                }
                return Err(unknown_outcome(&previous).into());
            }
            // The Challenge just answered, offered again with other terms, after
            // the last round or beside other offers too: its Credential doesn't
            // pay them, and the payer never accepted them.
            if let Some(previous) = previous.take_if(|previous| {
                let mut paid_terms = None;
                challenges
                    .iter()
                    .any(|offered| changes_terms(previous.challenge(), &mut paid_terms, offered))
            }) {
                return Err(reject_changed_terms(previous, &challenges).await.into());
            }
            // A payment requirement after the last round is final.
            if ended == Some(Reason::Exhausted) {
                break;
            }
            let selected = match self.payment.select(&challenges) {
                Ok(selected) => selected,
                Err(error) => {
                    // An expired or cross-realm Challenge ends the call, so a
                    // refused Credential is settled as refused first.
                    reject(previous.take()).await?;
                    return Err(error.into());
                }
            };
            let Some(challenge) = selected else {
                // Nothing payable after a credential is the server's final answer.
                reject(previous.take()).await?;
                return response.map_err(McpClientError::Transport);
            };
            // Only the Challenge of the Credential sent last can have it sent
            // again.
            if let Err(error) = lifecycle.dispatch(select_event(&challenge, previous.is_some())) {
                reject(previous.take()).await?;
                return Err(MppError::from(error).into());
            }
            let key = challenge.id.clone();
            // As mppx does with limits, a failed Credential is replaced rather
            // than sent again. A session Credential isn't, since paying again
            // would authorize another increment, nor is a payment already made.
            let replace = limits.is_set()
                && answer == Some(PaymentAnswer::CredentialFailed)
                && previous.as_ref().is_some_and(|previous| {
                    previous.challenge().intent.as_str() != "session"
                        && !crate::client::flow::already_settled(previous.credential())
                });

            let (pending, resent) = match previous.take() {
                // The same Challenge again: resend its Credential rather than
                // paying it twice.
                Some(previous)
                    if !replace && constant_time_eq(&previous.challenge().id, &challenge.id) =>
                {
                    if limits.max_resends.is_some_and(|max| resends >= max) {
                        let failed = answer == Some(PaymentAnswer::CredentialFailed);
                        let cause = if failed || previous.challenge().intent.as_str() == "session" {
                            refuse_resend(previous, &challenges).await
                        } else {
                            // The server neither took the payment nor said that it
                            // failed, so it may still settle: dropping it keeps
                            // the provider's state, as for a lost response.
                            Some(unknown_outcome(&previous))
                        };
                        return Err(limit_exceeded(
                            PaymentLimit::MaxResends,
                            challenge,
                            last_sent.as_ref(),
                            cause,
                        )
                        .into());
                    }
                    resends += 1;
                    (previous, true)
                }
                // A session Credential answered with a new Challenge is final,
                // as in the HTTP client: paying it would authorize another
                // voucher increment for the same call.
                Some(previous) if previous.challenge().intent.as_str() == "session" => {
                    end_session(previous, &challenges).await?;
                    return response.map_err(McpClientError::Transport);
                }
                previous => {
                    if let Some(previous) = previous {
                        // A refused hash or Zone credential's payment is already
                        // on chain: paying a new challenge would pay twice, so, as
                        // mppx does, hand back its transaction hash to reconcile.
                        let settled = crate::client::flow::already_settled(previous.credential())
                            .then(|| unknown_outcome(&previous));
                        previous.rollback().await?;
                        if let Some(error) = settled {
                            return Err(error.into());
                        }
                    }
                    // Checked before the `on_challenge` callback runs.
                    if limits.max_payments.is_some_and(|max| payments >= max) {
                        return Err(limit_exceeded(
                            PaymentLimit::MaxPayments,
                            challenge,
                            last_sent.as_ref(),
                            None,
                        )
                        .into());
                    }
                    payments += 1;
                    let management = McpManagement::new(&self.caller, params.clone());
                    let pending = self
                        .payment
                        .pay(&mut lifecycle, challenge, Some(&management))
                        .await?;
                    (pending, false)
                }
            };

            let mut paid = params.clone();
            if let Err(error) = self
                .caller
                .attach_credential(&mut paid, pending.credential())
            {
                pending.rollback().await?;
                return Err(error.into());
            }
            // The Credential goes out only where the lifecycle allows it, new or
            // sent again, and counts as a round.
            if let Err(error) = lifecycle.dispatch(Event::Send {
                key: Some(key),
                resent,
            }) {
                pending.rollback().await?;
                return Err(MppError::from(error).into());
            }

            if limits.is_set() {
                last_sent = Some(pending.credential().clone());
            }
            response = self.caller.call_tool(paid).await;
            if let Err(error) = &response {
                // The server may have accepted a credential whose answer was
                // lost: leave the payment unsettled.
                if !self.caller.is_definitive_error(error) {
                    return response.map_err(McpClientError::Transport);
                }
            }
            answer = self.payment_answer(&response);
            match answer {
                None => {
                    return match response {
                        Ok(output) => {
                            if let Some(receipt) = self.caller.receipt_from_output(&output) {
                                self.payment.record_receipt(pending.challenge(), &receipt);
                            }
                            pending.commit().await?;
                            Ok(output)
                        }
                        Err(error) => {
                            pending.rollback().await?;
                            Err(McpClientError::Transport(error))
                        }
                    };
                }
                // The server failed after taking the credential, so the
                // payment may have settled: like the HTTP client's 5xx, stop
                // without paying again or rolling back.
                Some(PaymentAnswer::ServerError) => {
                    return response.map_err(McpClientError::Transport)
                }
                // A reverted transaction is final too: a fresh payment would
                // most likely revert as well.
                Some(PaymentAnswer::Rejected | PaymentAnswer::Reverted) => {
                    pending.rollback().await?;
                    return response.map_err(McpClientError::Transport);
                }
                Some(
                    PaymentAnswer::PaymentRequired
                    | PaymentAnswer::CredentialFailed
                    | PaymentAnswer::InvalidChallenge,
                ) => previous = Some(pending),
            }
        }
        // The payment requirement answering the last round is final.
        reject(previous).await?;
        response.map_err(McpClientError::Transport)
    }

    fn payment_answer(&self, response: &Result<C::Output, C::Error>) -> Option<PaymentAnswer> {
        match response {
            Ok(output) => self.caller.payment_answer_from_output(output),
            Err(error) => self.caller.payment_answer_from_error(error),
        }
    }
}

/// Whether `offered` is `paid` offered again, by its ID, for another payment than
/// the one `paid`'s Credential makes. The description is for display, so servers
/// may reword it. `paid_terms` caches `paid`'s terms, so they're read once
/// however many offers repeat its ID.
fn changes_terms(
    paid: &PaymentChallenge,
    paid_terms: &mut Option<PaymentTerms>,
    offered: &PaymentChallenge,
) -> bool {
    if !constant_time_eq(&paid.id, &offered.id) {
        return false;
    }
    let paid_terms = paid_terms.get_or_insert_with(|| {
        let mut terms = paid.payment_terms();
        terms.description = None;
        terms
    });
    let mut offered = offered.payment_terms();
    offered.description = None;
    *paid_terms != offered
}

/// Settles a Credential whose Challenge the server offered again with other
/// terms, as one refused with a new Challenge, and returns the error that ends
/// the call.
async fn reject_changed_terms<P: PaymentProvider>(
    previous: PendingPayment<P>,
    challenges: &[PaymentChallenge],
) -> MppError {
    let error = MppError::invalid_challenge(
        &previous.challenge().id,
        "the server offered it again with different payment terms",
    );
    refuse_resend(previous, challenges).await.unwrap_or(error)
}

/// Settles a Credential that is not sent again although the server offered its
/// Challenge again, as one refused with a new Challenge. Returns the error to
/// reconcile it with when its payment may still settle, or that settling it
/// failed with.
async fn refuse_resend<P: PaymentProvider>(
    previous: PendingPayment<P>,
    challenges: &[PaymentChallenge],
) -> Option<MppError> {
    if crate::client::flow::already_settled(previous.credential()) {
        // Reported even when rolling back fails, so its hash isn't lost.
        let error = unknown_outcome(&previous);
        let _ = previous.rollback().await;
        return Some(error);
    }
    end_session(previous, challenges).await.err()
}

/// The error of a call that would go over `limit` to pay `challenge`, having
/// sent `last_sent` last.
fn limit_exceeded(
    limit: PaymentLimit,
    challenge: PaymentChallenge,
    last_sent: Option<&PaymentCredential>,
    cause: Option<MppError>,
) -> MppError {
    MppError::PaymentLimitExceeded {
        limit,
        reason: PaymentLimitReason::Count,
        credential: last_sent
            .and_then(|credential| crate::protocol::core::format_authorization(credential).ok())
            .map(SentCredential::new),
        challenge: Box::new(challenge),
        cause: cause.map(Box::new),
    }
}

/// The selection of `challenge`, which expires as it says. A Credential kept from
/// the round before goes again only for the Challenge it paid, so a round
/// `resendable` names the Challenge it selected.
fn select_event(challenge: &PaymentChallenge, resendable: bool) -> Event {
    Event::Select {
        key: resendable.then(|| challenge.id.clone()),
        expires: challenge.expires.clone(),
        now: OffsetDateTime::now_utc(),
    }
}

/// Settles a Credential the server answered with another payment requirement, as
/// the HTTP client does for a session. A channel open the server did not
/// acknowledge is left pending: the server can still submit it, so this fails
/// for the caller to reconcile it. Only a Challenge of the realm and method the
/// open paid acknowledges it, since the answer may offer others that selection
/// has not checked.
async fn end_session<P: PaymentProvider>(
    previous: PendingPayment<P>,
    challenges: &[PaymentChallenge],
) -> Result<(), MppError> {
    if !crate::client::flow::opens_session(previous.credential()) {
        return previous.rollback().await;
    }
    let paid = previous.challenge();
    let own: Vec<_> = challenges
        .iter()
        .filter(|challenge| challenge.realm == paid.realm && challenge.method == paid.method)
        .cloned()
        .collect();
    if !crate::client::flow::acknowledges_open(&own, previous.credential()) {
        return Err(MppError::SessionPaymentOutcomeUnknown {
            context: "the server did not acknowledge the channel open".into(),
        });
    }
    previous.commit().await
}

/// The error for a payment that may have settled, naming what reconciles it:
/// the transaction hash of a payment already on chain, or else the Challenge
/// the Credential paid.
fn unknown_outcome<P: PaymentProvider>(pending: &PendingPayment<P>) -> MppError {
    let credential = pending.credential();
    if crate::client::flow::already_settled(credential) {
        return MppError::PaymentOutcomeUnknown {
            transaction_hash: credential
                .payload
                .get("hash")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned(),
        };
    }
    MppError::UnknownPaymentOutcome {
        reference: Some(pending.challenge().id.clone()),
    }
}

/// Settles a previous round's Credential as refused: the server answered it
/// with a payment requirement that the call does not answer with it again.
async fn reject<P: PaymentProvider>(previous: Option<PendingPayment<P>>) -> Result<(), MppError> {
    match previous {
        Some(previous) => previous.rollback().await,
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        future::pending,
        sync::{
            atomic::{AtomicBool, AtomicUsize, Ordering},
            Arc, Mutex,
        },
    };

    use serde_json::{json, Value};

    use super::*;
    use crate::{
        mcp::{
            extract_receipt, extract_result_challenges, CREDENTIAL_META_KEY,
            PAYMENT_REQUIRED_META_KEY, RECEIPT_META_KEY,
        },
        Base64UrlJson, PaymentPayload,
    };

    #[derive(Default)]
    struct Lifecycle {
        abandons: AtomicUsize,
        commits: AtomicUsize,
        fail_commit: AtomicBool,
        management_receipts: Mutex<Vec<Option<Receipt>>>,
        pays: AtomicUsize,
        receipts: AtomicUsize,
        rollbacks: AtomicUsize,
    }

    #[derive(Clone)]
    struct TestProvider {
        lifecycle: Arc<Lifecycle>,
        supported: bool,
        tops_up: bool,
        opens: bool,
    }

    impl TestProvider {
        fn new() -> Self {
            Self {
                lifecycle: Arc::new(Lifecycle::default()),
                supported: true,
                tops_up: false,
                opens: false,
            }
        }

        fn unsupported() -> Self {
            Self {
                supported: false,
                ..Self::new()
            }
        }

        fn topping_up() -> Self {
            Self {
                tops_up: true,
                ..Self::new()
            }
        }
    }

    impl PaymentProvider for TestProvider {
        fn supports(&self, method: &str, intent: &str) -> bool {
            self.supported && method == "tempo" && (intent == "charge" || intent == "session")
        }

        async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            self.lifecycle.pays.fetch_add(1, Ordering::SeqCst);
            if self.opens {
                return Ok(PaymentCredential::new(
                    challenge.to_echo(),
                    json!({"action": "open", "channelId": "0xab", "cumulativeAmount": "1"}),
                ));
            }
            let payload = if challenge.intent.as_str() == "session" {
                PaymentPayload::proof("voucher")
            } else {
                PaymentPayload::hash("test-proof")
            };
            Ok(PaymentCredential::new(challenge.to_echo(), payload))
        }

        async fn pay_with_management(
            &self,
            challenge: &PaymentChallenge,
            _context: PaymentContext,
            management: &dyn ManagementTransport,
        ) -> Result<PaymentCredential, MppError> {
            if self.tops_up {
                let top_up =
                    PaymentCredential::new(challenge.to_echo(), PaymentPayload::hash("top-up"));
                let receipt = management.send(challenge, &top_up).await?;
                self.lifecycle
                    .management_receipts
                    .lock()
                    .unwrap()
                    .push(receipt);
            }
            self.pay(challenge).await
        }

        fn record_receipt(
            &self,
            _context: &PaymentContext,
            _challenge: &PaymentChallenge,
            _receipt: &Receipt,
        ) -> Option<u128> {
            self.lifecycle.receipts.fetch_add(1, Ordering::SeqCst);
            None
        }

        async fn commit_payment(
            &self,
            _challenge: &PaymentChallenge,
            _credential: &PaymentCredential,
        ) -> Result<(), MppError> {
            self.lifecycle.commits.fetch_add(1, Ordering::SeqCst);
            if self.lifecycle.fail_commit.load(Ordering::SeqCst) {
                Err(MppError::InvalidConfig(
                    "injected commit failure".to_owned(),
                ))
            } else {
                Ok(())
            }
        }

        async fn rollback_payment(
            &self,
            _challenge: &PaymentChallenge,
            _credential: &PaymentCredential,
        ) -> Result<(), MppError> {
            self.lifecycle.rollbacks.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn abandon_payment(&self, _challenge: &PaymentChallenge, _credential: &PaymentCredential) {
            self.lifecycle.abandons.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[derive(Debug)]
    struct TestError {
        challenges: Option<Vec<PaymentChallenge>>,
        definitive: bool,
        /// How the error answers a paid call: by its challenges when `None`.
        answer: Option<PaymentAnswer>,
        message: &'static str,
    }

    impl std::fmt::Display for TestError {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str(self.message)
        }
    }

    impl std::error::Error for TestError {}

    #[derive(Clone)]
    struct TestCaller {
        calls: Arc<Mutex<Vec<Value>>>,
        outcomes: Arc<Mutex<VecDeque<Result<Value, TestError>>>>,
    }

    impl TestCaller {
        fn new(outcomes: impl IntoIterator<Item = Result<Value, TestError>>) -> Self {
            Self {
                calls: Arc::new(Mutex::new(Vec::new())),
                outcomes: Arc::new(Mutex::new(outcomes.into_iter().collect())),
            }
        }
    }

    impl ToolCaller for TestCaller {
        type Params = Value;
        type Output = Value;
        type Error = TestError;

        async fn call_tool(&self, params: Self::Params) -> Result<Self::Output, Self::Error> {
            self.calls.lock().unwrap().push(params);
            self.outcomes
                .lock()
                .unwrap()
                .pop_front()
                .expect("test outcome")
        }

        fn payment_challenges_from_error(
            &self,
            error: &Self::Error,
        ) -> Option<Vec<PaymentChallenge>> {
            error.challenges.clone()
        }

        fn payment_challenges_from_output(
            &self,
            output: &Self::Output,
        ) -> Option<Vec<PaymentChallenge>> {
            output.get("_meta").and_then(extract_result_challenges)
        }

        fn receipt_from_output(&self, output: &Self::Output) -> Option<Receipt> {
            output.get("_meta").and_then(extract_receipt)
        }

        fn attach_credential(
            &self,
            params: &mut Self::Params,
            credential: &PaymentCredential,
        ) -> Result<(), MppError> {
            crate::mcp::attach_credential(params, credential);
            Ok(())
        }

        fn is_definitive_error(&self, error: &Self::Error) -> bool {
            error.definitive
        }

        fn payment_answer_from_error(&self, error: &Self::Error) -> Option<PaymentAnswer> {
            error.answer.or_else(|| {
                error
                    .challenges
                    .as_ref()
                    .map(|_| PaymentAnswer::PaymentRequired)
            })
        }

        fn payment_answer_from_output(&self, output: &Self::Output) -> Option<PaymentAnswer> {
            output
                .get("_meta")
                .and_then(crate::mcp::result_payment_answer)
        }
    }

    fn receipt_result(reference: &str) -> Value {
        json!({
            "content": [],
            "_meta": {
                RECEIPT_META_KEY: {
                    "status": "success",
                    "method": "tempo",
                    "timestamp": "2026-10-20T00:00:00Z",
                    "reference": reference,
                    "challengeId": "challenge-1",
                }
            }
        })
    }

    fn challenge() -> PaymentChallenge {
        PaymentChallenge::new(
            "challenge-1",
            "mcp.example.test",
            "tempo",
            "charge",
            Base64UrlJson::from_value(&json!({"amount": "1"})).unwrap(),
        )
    }

    fn payment_error(definitive: bool) -> TestError {
        TestError {
            challenges: Some(vec![challenge()]),
            definitive,
            answer: None,
            message: "payment required",
        }
    }

    fn transport_error(definitive: bool) -> TestError {
        TestError {
            challenges: None,
            definitive,
            answer: None,
            message: "tool failed",
        }
    }

    fn context() -> PaymentContext {
        PaymentContext {
            http_client: None,
            url: "https://mcp.example.test/mcp".parse().unwrap(),
            headers: reqwest::header::HeaderMap::new(),
        }
    }

    fn params() -> Value {
        json!({"name": "paid_tool", "arguments": {}})
    }

    #[tokio::test]
    async fn caller_payment_preferences_control_credential_creation() {
        for (header, allowed, invalid) in [
            ("", false, false),
            (", ,", false, false),
            ("tempo/charge;q=0", false, false),
            ("stripe/charge", false, false),
            ("tempo/charge", true, false),
            ("tempo/charge;q=invalid", false, true),
        ] {
            let provider = TestProvider::new();
            let mut context = context();
            context
                .headers
                .insert("accept-payment", header.parse().unwrap());
            let session = McpPayment::new(provider.clone(), context);
            let result = session.prepare(&[challenge()]).await;
            if invalid {
                assert!(result.is_err(), "{header}");
            } else {
                assert_eq!(result.unwrap().is_some(), allowed, "{header}");
            }
            assert_eq!(
                provider.lifecycle.pays.load(Ordering::SeqCst),
                usize::from(allowed)
            );
        }
    }

    #[tokio::test]
    async fn repeated_caller_preferences_never_create_credentials() {
        let provider = TestProvider::new();
        let mut context = context();
        for value in ["*/*", "tempo/charge;q=0"] {
            context
                .headers
                .append("accept-payment", value.parse().unwrap());
        }
        let session = McpPayment::new(provider.clone(), context);
        assert!(session.prepare(&[challenge()]).await.unwrap().is_none());
        assert_eq!(provider.lifecycle.pays.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn https_only_mode_refuses_to_pay_plain_http_resources() {
        for (url, require_https, paid) in [
            ("http://mcp.example.test/mcp", true, false),
            ("http://mcp.example.test/mcp", false, true),
            ("https://mcp.example.test/mcp", true, true),
            ("http://127.0.0.1:8080/mcp", true, true),
        ] {
            let caller =
                TestCaller::new([Err(payment_error(true)), Ok(json!({"content": "paid"}))]);
            let provider = TestProvider::new();
            let mut context = context();
            context.url = url.parse().unwrap();
            let client = McpClient::new(caller.clone(), provider.clone(), context)
                .with_require_https(require_https);

            let result = client.call_tool(params()).await;

            assert_eq!(result.is_ok(), paid, "{url} {require_https}");
            let calls = caller.calls.lock().unwrap();
            assert_eq!(calls.len(), if paid { 2 } else { 1 }, "{url}");
            assert!(calls[0]["_meta"].get(CREDENTIAL_META_KEY).is_none());
            assert_eq!(
                provider.lifecycle.pays.load(Ordering::SeqCst),
                usize::from(paid),
                "{url}"
            );
        }
    }

    #[tokio::test]
    async fn https_only_mode_refuses_management_credentials_for_plain_http_resources() {
        for (url, require_https, sent) in [
            ("http://mcp.example.test/mcp", true, false),
            ("http://mcp.example.test/mcp", false, true),
            ("https://mcp.example.test/mcp", true, true),
        ] {
            let caller = TestCaller::new([Ok(json!({"content": "closed"}))]);
            let mut context = context();
            context.url = url.parse().unwrap();
            let client = McpClient::new(caller.clone(), TestProvider::new(), context)
                .with_require_https(require_https);
            let credential =
                PaymentCredential::new(challenge().to_echo(), PaymentPayload::hash("close"));

            let result = client
                .management(params())
                .send(&challenge(), &credential)
                .await;

            assert_eq!(result.is_ok(), sent, "{url} {require_https}");
            assert_eq!(
                caller.calls.lock().unwrap().len(),
                usize::from(sent),
                "{url}"
            );
        }
    }

    #[tokio::test]
    async fn free_tool_calls_pass_through() {
        let caller = TestCaller::new([Ok(json!({"content": "free"}))]);
        let provider = TestProvider::new();
        let client = McpClient::new(caller.clone(), provider.clone(), context());

        let result = client.call_tool(params()).await.unwrap();

        assert_eq!(result["content"], "free");
        assert_eq!(caller.calls.lock().unwrap().len(), 1);
        assert_eq!(provider.lifecycle.pays.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn payment_errors_retry_once_and_commit() {
        let caller = TestCaller::new([Err(payment_error(true)), Ok(json!({"content": "paid"}))]);
        let provider = TestProvider::new();
        let client = McpClient::new(caller.clone(), provider.clone(), context());

        let result = client.call_tool(params()).await.unwrap();

        assert_eq!(result["content"], "paid");
        let calls = caller.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert!(calls[1]["_meta"].get(CREDENTIAL_META_KEY).is_some());
        assert_eq!(provider.lifecycle.pays.load(Ordering::SeqCst), 1);
        assert_eq!(provider.lifecycle.commits.load(Ordering::SeqCst), 1);
        assert_eq!(provider.lifecycle.rollbacks.load(Ordering::SeqCst), 0);
        assert_eq!(provider.lifecycle.abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn session_credential_answered_with_a_new_challenge_is_final() {
        let session = |id| TestError {
            challenges: Some(vec![PaymentChallenge::new(
                id,
                "mcp.example.test",
                "tempo",
                "session",
                Base64UrlJson::from_value(&json!({"amount": "1"})).unwrap(),
            )]),
            ..payment_error(true)
        };
        let caller = TestCaller::new([Err(session("session-1")), Err(session("session-2"))]);
        let provider = TestProvider::new();
        let client = McpClient::new(caller.clone(), provider.clone(), context());

        assert!(client.call_tool(params()).await.is_err());
        assert_eq!(caller.calls.lock().unwrap().len(), 2);
        assert_eq!(provider.lifecycle.pays.load(Ordering::SeqCst), 1);
        assert_eq!(provider.lifecycle.rollbacks.load(Ordering::SeqCst), 1);
    }

    /// A reverted transaction ends only a charge: a channel open answered
    /// with the marker and session Challenges alone is settled as for any
    /// new Challenge, kept pending since the answer does not acknowledge it,
    /// as in the HTTP client.
    #[tokio::test]
    async fn reverted_answer_to_a_session_open_keeps_it() {
        let session = |id| {
            PaymentChallenge::new(
                id,
                "mcp.example.test",
                "tempo",
                "session",
                Base64UrlJson::from_value(&json!({"amount": "1"})).unwrap(),
            )
        };
        let mut data = serde_json::to_value(
            crate::mcp::payment_required_error_with_problem(
                &session("session-2"),
                crate::error::PaymentErrorDetails::core("verification-failed"),
            )
            .data
            .unwrap(),
        )
        .unwrap();
        data["problem"]["details"] = json!({"revertedTransaction": "0x11de"});
        let caller = TestCaller::new([
            Err(TestError {
                challenges: Some(vec![session("session-1")]),
                ..payment_error(true)
            }),
            Ok(json!({"_meta": {PAYMENT_REQUIRED_META_KEY: data}, "isError": true})),
        ]);
        let provider = TestProvider {
            opens: true,
            ..TestProvider::new()
        };
        let client = McpClient::new(caller.clone(), provider.clone(), context());

        let error = client.call_tool(params()).await.unwrap_err();

        assert!(
            matches!(
                error,
                McpClientError::Payment(MppError::SessionPaymentOutcomeUnknown { .. })
            ),
            "{error:?}"
        );
        assert_eq!(caller.calls.lock().unwrap().len(), 2);
        assert_eq!(provider.lifecycle.pays.load(Ordering::SeqCst), 1);
        assert_eq!(provider.lifecycle.rollbacks.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn session_open_is_kept_unless_the_new_challenge_acknowledges_it() {
        let session = |id, request: Value| TestError {
            challenges: Some(vec![PaymentChallenge::new(
                id,
                "mcp.example.test",
                "tempo",
                "session",
                Base64UrlJson::from_value(&request).unwrap(),
            )]),
            ..payment_error(true)
        };
        let snapshot = |accepted| {
            json!({
                "amount": "1",
                "methodDetails": {
                    "sessionSnapshot": {"channelId": "0xAB", "acceptedCumulative": accepted}
                }
            })
        };
        for (answer, acknowledged) in [
            (json!({"amount": "1"}), false),
            (snapshot("0"), false),
            (snapshot("1"), true),
        ] {
            let caller = TestCaller::new([
                Err(session("session-1", json!({"amount": "1"}))),
                Err(session("session-2", answer.clone())),
            ]);
            let provider = TestProvider {
                opens: true,
                ..TestProvider::new()
            };
            let client = McpClient::new(caller.clone(), provider.clone(), context());

            let error = client.call_tool(params()).await.unwrap_err();

            assert_eq!(
                matches!(
                    error,
                    McpClientError::Payment(MppError::SessionPaymentOutcomeUnknown { .. })
                ),
                !acknowledged,
                "{answer}"
            );
            assert_eq!(caller.calls.lock().unwrap().len(), 2, "{answer}");
            let lifecycle = &provider.lifecycle;
            assert_eq!(lifecycle.pays.load(Ordering::SeqCst), 1, "{answer}");
            assert_eq!(lifecycle.rollbacks.load(Ordering::SeqCst), 0, "{answer}");
            assert_eq!(
                lifecycle.commits.load(Ordering::SeqCst),
                usize::from(acknowledged),
                "{answer}"
            );
            assert_eq!(
                lifecycle.abandons.load(Ordering::SeqCst),
                usize::from(!acknowledged),
                "{answer}"
            );
        }
    }

    #[tokio::test]
    async fn payment_required_results_retry_once_and_commit() {
        let caller = TestCaller::new([
            Ok(json!({
                "_meta": {
                    PAYMENT_REQUIRED_META_KEY: {"challenges": [challenge()]}
                },
                "isError": true
            })),
            Ok(json!({"content": "paid"})),
        ]);
        let provider = TestProvider::new();
        let client = McpClient::new(caller, provider.clone(), context());

        let result = client.call_tool(params()).await.unwrap();

        assert_eq!(result["content"], "paid");
        assert_eq!(provider.lifecycle.commits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn paid_calls_record_their_receipt() {
        let caller = TestCaller::new([Err(payment_error(true)), Ok(receipt_result("0xpaid"))]);
        let provider = TestProvider::new();
        let client = McpClient::new(caller, provider.clone(), context());

        client.call_tool(params()).await.unwrap();

        assert_eq!(provider.lifecycle.receipts.load(Ordering::SeqCst), 1);
        assert_eq!(provider.lifecycle.commits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn management_credentials_repeat_the_tool_call() {
        let caller = TestCaller::new([
            Err(payment_error(true)),
            Ok(receipt_result("0xtopup")),
            Ok(json!({"content": "paid"})),
        ]);
        let provider = TestProvider::topping_up();
        let client = McpClient::new(caller.clone(), provider.clone(), context());

        let result = client.call_tool(params()).await.unwrap();

        assert_eq!(result["content"], "paid");
        let calls = caller.calls.lock().unwrap();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[1]["name"], "paid_tool");
        let top_up = crate::mcp::extract_credential(&calls[1]["_meta"]).unwrap();
        assert_eq!(top_up.charge_payload().unwrap().tx_hash(), Some("top-up"));
        assert!(calls[2]["_meta"].get(CREDENTIAL_META_KEY).is_some());
        let receipts = provider.lifecycle.management_receipts.lock().unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].as_ref().unwrap().reference, "0xtopup");
        assert_eq!(provider.lifecycle.commits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn rejected_management_credentials_fail_the_payment() {
        let caller = TestCaller::new([
            Err(payment_error(true)),
            Ok(json!({
                "_meta": {
                    PAYMENT_REQUIRED_META_KEY: {"challenges": [challenge()]}
                },
                "isError": true
            })),
        ]);
        let provider = TestProvider::topping_up();
        let client = McpClient::new(caller, provider.clone(), context());

        let error = client.call_tool(params()).await.unwrap_err();

        assert!(matches!(error, McpClientError::Payment(_)));
        assert_eq!(provider.lifecycle.pays.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn definitive_management_rejections_are_not_transport_failures() {
        let credential = PaymentCredential::new(challenge().to_echo(), PaymentPayload::hash("x"));
        for (outcome, ambiguous) in [
            (payment_error(true), false),
            // Challenges alone (for example -32603 internal-payment-error after
            // a broadcast) do not make a rejection definitive.
            (payment_error(false), true),
            (transport_error(true), false),
            (transport_error(false), true),
        ] {
            let caller = TestCaller::new([Err(outcome)]);
            let management = McpManagement::new(&caller, params());
            let error = management
                .send(&challenge(), &credential)
                .await
                .unwrap_err();
            // Sessions treat only MppError::Http as an unknown top-up outcome.
            assert_eq!(matches!(error, MppError::Http(_)), ambiguous, "{error}");
        }
    }

    #[derive(Clone, Default)]
    struct UnfundedSessionProvider {
        paid: Arc<Mutex<Vec<String>>>,
    }

    impl PaymentProvider for UnfundedSessionProvider {
        fn supports(&self, method: &str, intent: &str) -> bool {
            method == "tempo" && (intent == "session" || intent == "charge")
        }

        async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            if challenge.intent.as_str() == "session" {
                return Err(MppError::InvalidConfig(
                    "insufficient balance for the suggested deposit".to_owned(),
                ));
            }
            self.paid.lock().unwrap().push(challenge.id.clone());
            Ok(PaymentCredential::new(
                challenge.to_echo(),
                PaymentPayload::hash("charge"),
            ))
        }
    }

    #[tokio::test]
    async fn unpayable_preferred_challenge_is_not_replaced_by_the_next() {
        let session = PaymentChallenge::new(
            "session-1",
            "mcp.example.test",
            "tempo",
            "session",
            Base64UrlJson::from_value(&json!({"amount": "1"})).unwrap(),
        );
        let provider = UnfundedSessionProvider::default();
        let payment = McpPayment::new(provider.clone(), context());

        // As in mppx, only the preferred offer is paid and its error returned.
        let error = payment
            .prepare(&[session, challenge()])
            .await
            .err()
            .unwrap();

        assert!(error.to_string().contains("insufficient balance"));
        assert!(provider.paid.lock().unwrap().is_empty());
    }

    #[derive(Clone, Default)]
    struct AmbiguousProvider(Arc<AtomicUsize>, u8);

    impl PaymentProvider for AmbiguousProvider {
        fn supports(&self, method: &str, intent: &str) -> bool {
            method == "tempo" && intent == "charge"
        }
        async fn pay(&self, _: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(match self.1 {
                0 => MppError::PaymentOutcomeUnknown {
                    transaction_hash: "0x1234".into(),
                },
                1 => MppError::SessionPaymentOutcomeUnknown {
                    context: "top-up timed out".into(),
                },
                _ => MppError::ZoneWithdrawalBounced {
                    challenge_id: "challenge-1".into(),
                    sender_tag: "0x22".into(),
                    zone_id: 3,
                },
            })
        }
    }

    #[tokio::test]
    async fn ambiguous_payment_does_not_try_another_offer() {
        for kind in 0..3 {
            let provider = AmbiguousProvider(Arc::new(AtomicUsize::new(0)), kind);
            let payment = McpPayment::new(provider.clone(), context());
            let first = challenge();
            let mut second = challenge();
            second.id = "second-offer".into();
            let error = payment.prepare(&[first, second]).await.err().unwrap();
            assert!(matches!(
                error,
                MppError::PaymentOutcomeUnknown { .. }
                    | MppError::SessionPaymentOutcomeUnknown { .. }
                    | MppError::ZoneWithdrawalBounced { .. }
            ));
            assert_eq!(provider.0.load(Ordering::SeqCst), 1);
        }
    }

    /// Fails every payment with the error `fail` builds, counting attempts.
    #[derive(Clone)]
    struct FailingProvider {
        attempts: Arc<Mutex<Vec<String>>>,
        fail: fn() -> MppError,
    }

    impl FailingProvider {
        fn new(fail: fn() -> MppError) -> Self {
            Self {
                attempts: Arc::default(),
                fail,
            }
        }
    }

    impl PaymentProvider for FailingProvider {
        fn supports(&self, method: &str, intent: &str) -> bool {
            method == "tempo" && intent == "charge"
        }
        async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            self.attempts.lock().unwrap().push(challenge.id.clone());
            Err((self.fail)())
        }
    }

    fn two_offers() -> [PaymentChallenge; 2] {
        let first = challenge();
        let mut second = challenge();
        second.id = "second-offer".into();
        [first, second]
    }

    fn offering_two() -> TestError {
        TestError {
            challenges: Some(two_offers().to_vec()),
            ..payment_error(true)
        }
    }

    #[tokio::test]
    async fn on_challenge_allows_or_declines_the_selected_payment() {
        for allow in [true, false] {
            let caller = TestCaller::new([Err(offering_two()), Ok(json!({"content": "paid"}))]);
            let provider = TestProvider::new();
            let asked = Arc::new(Mutex::new(Vec::new()));
            let client = McpClient::new(caller.clone(), provider.clone(), context())
                .with_on_challenge({
                    let asked = asked.clone();
                    move |challenge| {
                        asked.lock().unwrap().push(challenge.id);
                        async move {
                            Ok(if allow {
                                ChallengeDecision::Allow
                            } else {
                                ChallengeDecision::Decline
                            })
                        }
                    }
                });

            let result = client.call_tool(params()).await;

            assert_eq!(*asked.lock().unwrap(), ["challenge-1"]);
            if allow {
                assert_eq!(result.unwrap()["content"], "paid");
            } else {
                assert!(matches!(
                    result,
                    Err(McpClientError::Payment(MppError::PaymentDeclined))
                ));
            }
            assert_eq!(caller.calls.lock().unwrap().len(), 1 + usize::from(allow));
            assert_eq!(
                provider.lifecycle.pays.load(Ordering::SeqCst),
                usize::from(allow)
            );
        }
    }

    #[tokio::test]
    async fn on_challenge_error_is_returned_without_paying() {
        let caller = TestCaller::new([Err(offering_two())]);
        let provider = TestProvider::new();
        let client = McpClient::new(caller.clone(), provider.clone(), context())
            .with_on_challenge(|_| async { Err("history unavailable".into()) });

        let error = client.call_tool(params()).await.unwrap_err();

        assert!(matches!(
            &error,
            McpClientError::Payment(MppError::OnChallengeFailed(source))
                if source.to_string() == "history unavailable"
        ));
        assert_eq!(caller.calls.lock().unwrap().len(), 1);
        assert_eq!(provider.lifecycle.pays.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn challenge_that_expires_during_on_challenge_is_not_paid() {
        let expires = (OffsetDateTime::now_utc() + time::Duration::seconds(1))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let provider = TestProvider::new();
        let payment = McpPayment::new(provider.clone(), context()).with_on_challenge(|_| async {
            tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
            Ok(ChallengeDecision::Allow)
        });

        let result = payment.prepare(&[challenge().with_expires(expires)]).await;

        assert!(matches!(result, Err(MppError::PaymentExpired(_))));
        assert_eq!(provider.lifecycle.pays.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn uncertain_failures_do_not_try_another_offer() {
        let cases: [fn() -> MppError; 3] = [
            || MppError::UnknownPaymentOutcome { reference: None },
            || MppError::UnknownPaymentOutcome {
                reference: Some("req-1".into()),
            },
            || MppError::Http("response lost".into()),
        ];
        for fail in cases {
            let provider = FailingProvider::new(fail);
            let payment = McpPayment::new(provider.clone(), context());
            let error = payment.prepare(&two_offers()).await.err().unwrap();
            assert_eq!(error.to_string(), fail().to_string());
            assert_eq!(
                *provider.attempts.lock().unwrap(),
                vec!["challenge-1".to_owned()]
            );
        }
    }

    #[tokio::test]
    async fn definitive_failures_do_not_try_another_offer() {
        let provider = FailingProvider::new(|| MppError::InsufficientBalance(Some("empty".into())));
        let payment = McpPayment::new(provider.clone(), context());
        let error = payment.prepare(&two_offers()).await.err().unwrap();
        assert!(matches!(error, MppError::InsufficientBalance(_)));
        assert_eq!(
            *provider.attempts.lock().unwrap(),
            vec!["challenge-1".to_owned()]
        );
    }

    #[test]
    fn unknown_payment_outcome_names_its_reference() {
        assert_eq!(
            MppError::UnknownPaymentOutcome { reference: None }.to_string(),
            "payment outcome unknown; reconcile before retrying"
        );
        assert_eq!(
            MppError::UnknownPaymentOutcome {
                reference: Some("req-1".into())
            }
            .to_string(),
            "payment outcome unknown (ref req-1); reconcile before retrying"
        );
    }

    /// A wire challenge whose `header` selects `name`.
    fn challenge_with_header(id: &str, name: &str) -> Value {
        let mut value = serde_json::to_value(challenge()).unwrap();
        value["id"] = id.into();
        value["header"] = name.into();
        value
    }

    fn payment_required_result(challenges: Vec<Value>) -> Value {
        json!({
            "_meta": {PAYMENT_REQUIRED_META_KEY: {"challenges": challenges}},
            "isError": true
        })
    }

    #[tokio::test]
    async fn unsupported_credential_header_offer_is_skipped_for_valid_challenge() {
        for name in ["Authorization", "", "X-Payment"] {
            let offers = vec![
                challenge_with_header("unsupported", name),
                serde_json::to_value(challenge()).unwrap(),
            ];
            let caller = TestCaller::new([
                Ok(payment_required_result(offers)),
                Ok(json!({"content": "paid"})),
            ]);
            let provider = TestProvider::new();
            let client = McpClient::new(caller.clone(), provider.clone(), context());

            let result = client.call_tool(params()).await.unwrap();

            assert_eq!(result["content"], "paid", "{name:?}");
            assert_eq!(
                provider.lifecycle.pays.load(Ordering::SeqCst),
                1,
                "{name:?}"
            );
            let calls = caller.calls.lock().unwrap();
            assert_eq!(
                calls[1]["_meta"][CREDENTIAL_META_KEY]["challenge"]["id"], "challenge-1",
                "{name:?}"
            );
        }
    }

    #[tokio::test]
    async fn only_unsupported_credential_header_offer_is_never_paid() {
        for name in ["Authorization", "", "X-Payment"] {
            let caller =
                TestCaller::new([Ok(payment_required_result(vec![challenge_with_header(
                    "unsupported",
                    name,
                )]))]);
            let provider = TestProvider::new();
            let client = McpClient::new(caller.clone(), provider.clone(), context());

            let result = client.call_tool(params()).await.unwrap();

            // Treated as offering no supported challenge: the result is returned unpaid.
            assert_eq!(result["isError"], true, "{name:?}");
            assert_eq!(
                provider.lifecycle.pays.load(Ordering::SeqCst),
                0,
                "{name:?}"
            );
            assert_eq!(caller.calls.lock().unwrap().len(), 1, "{name:?}");
        }
    }

    #[tokio::test]
    async fn paid_retry_answered_only_with_unsupported_header_offer_is_rolled_back() {
        for offers in [
            vec![challenge_with_header("unsupported", "Authorization")],
            // A malformed neighbour must not hide the payment requirement.
            vec![
                challenge_with_header("unsupported", "Authorization"),
                json!({}),
            ],
        ] {
            let caller = TestCaller::new([
                Err(payment_error(true)),
                Ok(payment_required_result(offers)),
            ]);
            let provider = TestProvider::new();
            let client = McpClient::new(caller.clone(), provider.clone(), context());

            client.call_tool(params()).await.unwrap();

            assert_eq!(provider.lifecycle.pays.load(Ordering::SeqCst), 1);
            assert_eq!(provider.lifecycle.commits.load(Ordering::SeqCst), 0);
            assert_eq!(provider.lifecycle.rollbacks.load(Ordering::SeqCst), 1);
        }
    }

    /// A caller that inherits the default payment-answer classification.
    #[derive(Clone)]
    struct DefaultAnswerCaller(TestCaller);

    impl ToolCaller for DefaultAnswerCaller {
        type Params = Value;
        type Output = Value;
        type Error = TestError;

        async fn call_tool(&self, params: Self::Params) -> Result<Self::Output, Self::Error> {
            self.0.call_tool(params).await
        }

        fn payment_challenges_from_error(
            &self,
            error: &Self::Error,
        ) -> Option<Vec<PaymentChallenge>> {
            self.0.payment_challenges_from_error(error)
        }

        fn payment_challenges_from_output(
            &self,
            output: &Self::Output,
        ) -> Option<Vec<PaymentChallenge>> {
            self.0.payment_challenges_from_output(output)
        }

        fn attach_credential(
            &self,
            params: &mut Self::Params,
            credential: &PaymentCredential,
        ) -> Result<(), MppError> {
            self.0.attach_credential(params, credential)
        }

        fn is_definitive_error(&self, error: &Self::Error) -> bool {
            self.0.is_definitive_error(error)
        }
    }

    #[tokio::test]
    async fn paid_retry_answered_only_with_invalid_method_offers_is_rolled_back() {
        for method in ["tempo-v2", "x402"] {
            let mut offer = serde_json::to_value(challenge()).unwrap();
            offer["id"] = "other".into();
            offer["method"] = method.into();
            let caller = TestCaller::new([
                Err(payment_error(true)),
                Ok(payment_required_result(vec![offer])),
            ]);
            let provider = TestProvider::new();
            let client = McpClient::new(DefaultAnswerCaller(caller), provider.clone(), context());

            let result = client.call_tool(params()).await.unwrap();

            assert_eq!(result["isError"], true, "{method}");
            assert_eq!(
                provider.lifecycle.pays.load(Ordering::SeqCst),
                1,
                "{method}"
            );
            assert_eq!(
                provider.lifecycle.commits.load(Ordering::SeqCst),
                0,
                "{method}"
            );
            assert_eq!(
                provider.lifecycle.rollbacks.load(Ordering::SeqCst),
                1,
                "{method}"
            );
        }
    }

    #[tokio::test]
    async fn unsupported_challenges_preserve_the_original_error() {
        let caller = TestCaller::new([Err(payment_error(true))]);
        let provider = TestProvider::unsupported();
        let client = McpClient::new(caller, provider.clone(), context());

        let error = client.call_tool(params()).await.unwrap_err();

        assert!(matches!(error, McpClientError::Transport(_)));
        assert_eq!(provider.lifecycle.pays.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn definitive_rejection_rolls_back() {
        let caller = TestCaller::new([Err(payment_error(true)), Err(transport_error(true))]);
        let provider = TestProvider::new();
        let client = McpClient::new(caller, provider.clone(), context());

        let error = client.call_tool(params()).await.unwrap_err();

        assert!(matches!(error, McpClientError::Transport(_)));
        assert_eq!(provider.lifecycle.rollbacks.load(Ordering::SeqCst), 1);
        assert_eq!(provider.lifecycle.abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn ambiguous_delivery_only_abandons_transient_state() {
        let caller = TestCaller::new([Err(payment_error(true)), Err(transport_error(false))]);
        let provider = TestProvider::new();
        let client = McpClient::new(caller, provider.clone(), context());

        let error = client.call_tool(params()).await.unwrap_err();

        assert!(matches!(error, McpClientError::Transport(_)));
        assert_eq!(provider.lifecycle.rollbacks.load(Ordering::SeqCst), 0);
        assert_eq!(provider.lifecycle.abandons.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn commit_failure_preserves_ambiguous_payment_state() {
        let caller = TestCaller::new([Err(payment_error(true)), Ok(json!({"content": "paid"}))]);
        let provider = TestProvider::new();
        provider.lifecycle.fail_commit.store(true, Ordering::SeqCst);
        let client = McpClient::new(caller, provider.clone(), context());

        let error = client.call_tool(params()).await.unwrap_err();

        assert!(matches!(error, McpClientError::Payment(_)));
        assert_eq!(provider.lifecycle.commits.load(Ordering::SeqCst), 1);
        assert_eq!(provider.lifecycle.rollbacks.load(Ordering::SeqCst), 0);
        assert_eq!(provider.lifecycle.abandons.load(Ordering::SeqCst), 1);
    }

    #[derive(Clone)]
    struct BlockingCaller {
        calls: Arc<AtomicUsize>,
    }

    impl ToolCaller for BlockingCaller {
        type Params = Value;
        type Output = Value;
        type Error = TestError;

        async fn call_tool(&self, _params: Self::Params) -> Result<Self::Output, Self::Error> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(payment_error(true))
            } else {
                pending().await
            }
        }

        fn payment_challenges_from_error(
            &self,
            error: &Self::Error,
        ) -> Option<Vec<PaymentChallenge>> {
            error.challenges.clone()
        }

        fn attach_credential(
            &self,
            params: &mut Self::Params,
            credential: &PaymentCredential,
        ) -> Result<(), MppError> {
            crate::mcp::attach_credential(params, credential);
            Ok(())
        }
    }

    #[tokio::test]
    async fn cancellation_abandons_transient_state_without_rollback() {
        let calls = Arc::new(AtomicUsize::new(0));
        let provider = TestProvider::new();
        let client = wrap(
            BlockingCaller {
                calls: Arc::clone(&calls),
            },
            provider.clone(),
            context(),
        );
        let task = tokio::spawn(async move { client.call_tool(params()).await });
        while calls.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }

        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());

        assert_eq!(provider.lifecycle.rollbacks.load(Ordering::SeqCst), 0);
        assert_eq!(provider.lifecycle.abandons.load(Ordering::SeqCst), 1);
    }

    /// A zero-amount Tempo proof refused with a `credit_insufficient`
    /// payment requirement that offers only the real charge starts a new
    /// challenge round, as mppx's MCP client does.
    #[cfg(feature = "tempo")]
    mod new_challenge_rounds {
        use super::*;
        use crate::client::{TempoProvider, DEFAULT_MAX_PAYMENT_RETRIES};
        use crate::error::PaymentErrorDetails;

        const CURRENCY: &str = "0x20c0000000000000000000000000000000000000";
        const REALM: &str = "mcp.example.test";

        /// Signs zero-amount proofs with a real `TempoProvider` and its
        /// policy (charges capped at 10000), and pays other charges with a
        /// pull-mode transaction credential, recording what it pays.
        #[derive(Clone)]
        struct CreditProvider {
            tempo: TempoProvider,
            paid: Arc<Mutex<Vec<String>>>,
            commits: Arc<AtomicUsize>,
            rollbacks: Arc<AtomicUsize>,
            abandons: Arc<AtomicUsize>,
        }

        impl CreditProvider {
            fn new() -> Self {
                let signer = alloy::signers::local::PrivateKeySigner::random();
                Self {
                    tempo: TempoProvider::new(signer, "https://rpc.example.com")
                        .unwrap()
                        .with_expected_chain_id(42431)
                        .with_currencies([CURRENCY])
                        .with_max_atomic_amount(alloy::primitives::U256::from(10_000)),
                    paid: Arc::default(),
                    commits: Arc::default(),
                    rollbacks: Arc::default(),
                    abandons: Arc::default(),
                }
            }

            fn paid(&self) -> Vec<String> {
                self.paid.lock().unwrap().clone()
            }
        }

        impl PaymentProvider for CreditProvider {
            fn supports(&self, method: &str, intent: &str) -> bool {
                self.tempo.supports(method, intent)
            }

            fn select_challenge<'a>(
                &self,
                challenges: &[&'a PaymentChallenge],
            ) -> Option<&'a PaymentChallenge> {
                self.tempo.select_challenge(challenges)
            }

            async fn pay(
                &self,
                challenge: &PaymentChallenge,
            ) -> Result<PaymentCredential, MppError> {
                self.paid.lock().unwrap().push(challenge.id.clone());
                let request: crate::protocol::intents::ChargeRequest =
                    challenge.request.decode()?;
                if request.amount == "0" {
                    return self.tempo.pay(challenge).await;
                }
                Ok(PaymentCredential::new(
                    challenge.to_echo(),
                    PaymentPayload::transaction("0x76signed"),
                ))
            }

            async fn commit_payment(
                &self,
                _: &PaymentChallenge,
                _: &PaymentCredential,
            ) -> Result<(), MppError> {
                self.commits.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }

            async fn rollback_payment(
                &self,
                _: &PaymentChallenge,
                _: &PaymentCredential,
            ) -> Result<(), MppError> {
                self.rollbacks.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }

            fn abandon_payment(&self, _: &PaymentChallenge, _: &PaymentCredential) {
                self.abandons.fetch_add(1, Ordering::SeqCst);
            }
        }

        fn charge_in(id: &str, realm: &str, amount: &str) -> PaymentChallenge {
            let request = Base64UrlJson::from_value(&json!({
                "amount": amount,
                "currency": CURRENCY,
                "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
                "methodDetails": { "chainId": 42431 }
            }))
            .unwrap();
            PaymentChallenge::new(id, realm, "tempo", "charge", request)
        }

        fn charge(id: &str, amount: &str) -> PaymentChallenge {
            charge_in(id, REALM, amount)
        }

        /// A definitive payment-required error offering `challenges`.
        fn required(challenges: Vec<PaymentChallenge>) -> TestError {
            TestError {
                challenges: Some(challenges),
                definitive: true,
                answer: None,
                message: "credit_insufficient",
            }
        }

        fn proof_then_charge() -> TestError {
            required(vec![charge("proof-1", "0"), charge("charge-1", "10000")])
        }

        fn required_result(challenges: Vec<PaymentChallenge>) -> Value {
            payment_required_result(
                challenges
                    .iter()
                    .map(|challenge| serde_json::to_value(challenge).unwrap())
                    .collect(),
            )
        }

        fn sent_credentials(caller: &TestCaller) -> Vec<Value> {
            caller
                .calls
                .lock()
                .unwrap()
                .iter()
                .filter_map(|call| call["_meta"].get(CREDENTIAL_META_KEY).cloned())
                .collect()
        }

        fn paying_client(
            outcomes: impl IntoIterator<Item = Result<Value, TestError>>,
        ) -> (
            McpClient<TestCaller, CreditProvider>,
            TestCaller,
            CreditProvider,
        ) {
            let caller = TestCaller::new(outcomes);
            let provider = CreditProvider::new();
            let client = McpClient::new(caller.clone(), provider.clone(), context());
            (client, caller, provider)
        }

        fn failed(challenges: Vec<PaymentChallenge>) -> TestError {
            TestError {
                answer: Some(PaymentAnswer::CredentialFailed),
                ..required(challenges)
            }
        }

        /// Asserts that `result` ended over `limit`, and returns the
        /// Credential, Challenge ID and cause it names.
        fn limit_error(
            result: Result<Value, McpClientError<TestError>>,
            expected: PaymentLimit,
        ) -> (Option<SentCredential>, String, Option<MppError>) {
            let Err(McpClientError::Payment(error)) = result else {
                panic!("the call did not end over its limit");
            };
            assert_eq!(crate::error::code(&error), Some("payment_limit_exceeded"));
            let logged = format!("{error} {error:?}");
            let MppError::PaymentLimitExceeded {
                limit,
                reason,
                credential,
                challenge,
                cause,
            } = error
            else {
                panic!("unexpected error: {error}");
            };
            assert_eq!((limit, reason), (expected, PaymentLimitReason::Count));
            // The error can be logged; the Credential can't.
            if let Some(credential) = &credential {
                assert!(!logged.contains(credential.as_str()));
            }
            (credential, challenge.id, cause.map(|cause| *cause))
        }

        #[tokio::test]
        async fn repeated_challenge_counts_as_a_resend_not_a_payment() {
            let repeat = || required(vec![charge("charge-1", "10000")]);
            for limits in [
                CallLimits::default(),
                CallLimits::default().with_max_payments(1),
                CallLimits::default().with_max_resends(1),
            ] {
                let (client, caller, provider) =
                    paying_client([Err(repeat()), Err(repeat()), Ok(receipt_result("paid"))]);

                client
                    .call_tool_with_limits(params(), limits)
                    .await
                    .unwrap();

                assert_eq!(provider.paid(), ["charge-1"], "{limits:?}");
                let sent = sent_credentials(&caller);
                assert_eq!(sent.len(), 2);
                assert_eq!(sent[0], sent[1]);
                assert_eq!(provider.commits.load(Ordering::SeqCst), 1);
            }
        }

        #[tokio::test]
        async fn max_resends_ends_the_call_without_sending_again() {
            for (max_resends, sends) in [(0, 1), (1, 2)] {
                let repeat = || Err(required(vec![charge("charge-1", "10000")]));
                let (client, caller, provider) = paying_client([repeat(), repeat(), repeat()]);
                let client = client.with_max_resends(max_resends);

                let result = client.call_tool(params()).await;

                let (credential, challenge, cause) = limit_error(result, PaymentLimit::MaxResends);
                let sent = sent_credentials(&caller);
                assert_eq!(sent.len(), sends);
                let credential =
                    crate::protocol::core::parse_authorization(credential.unwrap().as_str())
                        .unwrap();
                assert_eq!(credential.challenge.id, sent[0]["challenge"]["id"]);
                assert_eq!(credential.payload, sent[0]["payload"]);
                assert_eq!(challenge, "charge-1");
                // The server never said that the payment failed.
                assert!(matches!(
                    cause,
                    Some(MppError::UnknownPaymentOutcome { reference: Some(id) }) if id == "charge-1"
                ));
                assert_eq!(provider.paid(), ["charge-1"]);
                assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 0);
                assert_eq!(provider.abandons.load(Ordering::SeqCst), 1);
            }
        }

        #[tokio::test]
        async fn max_resends_reports_a_push_payment_as_unknown() {
            let caller = TestCaller::new([Err(payment_error(true)), Err(payment_error(true))]);
            let provider = TestProvider::new();
            let client = McpClient::new(caller, provider.clone(), context()).with_max_resends(0);

            let result = client.call_tool(params()).await;

            let (_, _, cause) = limit_error(result, PaymentLimit::MaxResends);
            assert!(matches!(
                cause,
                Some(MppError::PaymentOutcomeUnknown { transaction_hash }) if transaction_hash == "test-proof"
            ));
            assert_eq!(provider.lifecycle.pays.load(Ordering::SeqCst), 1);
        }

        #[tokio::test]
        async fn max_payments_ends_the_call_before_the_callback_and_payment() {
            // A zero-amount proof counts as a payment.
            for (max_payments, asked_for) in [(0, vec![]), (1, vec!["proof-1"])] {
                let asked = Arc::new(Mutex::new(Vec::new()));
                let (client, caller, provider) = paying_client([
                    Err(proof_then_charge()),
                    Err(required(vec![charge("charge-1", "10000")])),
                ]);
                let client = client.with_max_payments(max_payments).with_on_challenge({
                    let asked = asked.clone();
                    move |challenge| {
                        asked.lock().unwrap().push(challenge.id);
                        async { Ok(ChallengeDecision::Allow) }
                    }
                });

                let result = client.call_tool(params()).await;

                let (credential, challenge, _) = limit_error(result, PaymentLimit::MaxPayments);
                assert_eq!(credential.is_some(), max_payments > 0);
                assert_eq!(challenge, ["proof-1", "charge-1"][max_payments]);
                assert_eq!(*asked.lock().unwrap(), asked_for);
                assert_eq!(provider.paid(), asked_for);
                assert_eq!(sent_credentials(&caller).len(), max_payments);
            }
        }

        #[tokio::test]
        async fn failed_credential_is_replaced_only_in_a_call_with_limits() {
            let answers = || {
                [
                    Err(required(vec![charge("charge-1", "10000")])),
                    Err(failed(vec![charge("charge-1", "10000")])),
                    Ok(receipt_result("paid")),
                ]
            };
            // Without limits it is sent again, as before.
            let (client, _, provider) = paying_client(answers());
            client.call_tool(params()).await.unwrap();
            assert_eq!(provider.paid(), ["charge-1"]);

            let (client, _, provider) = paying_client(answers());
            let client = client.with_max_payments(2).with_max_resends(0);
            client.call_tool(params()).await.unwrap();
            assert_eq!(provider.paid(), ["charge-1", "charge-1"]);
            assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 1);
            assert_eq!(provider.commits.load(Ordering::SeqCst), 1);

            let (client, _, provider) = paying_client(answers());
            let result = client.with_max_payments(1).call_tool(params()).await;
            limit_error(result, PaymentLimit::MaxPayments);
            assert_eq!(provider.paid(), ["charge-1"]);
        }

        #[tokio::test]
        async fn failed_push_payment_is_sent_again_not_replaced() {
            let failed = || TestError {
                answer: Some(PaymentAnswer::CredentialFailed),
                ..payment_error(true)
            };
            let caller = TestCaller::new([
                Err(payment_error(true)),
                Err(failed()),
                Ok(json!({"content": "paid"})),
            ]);
            let provider = TestProvider::new();
            let client =
                McpClient::new(caller.clone(), provider.clone(), context()).with_max_payments(3);

            client.call_tool(params()).await.unwrap();

            assert_eq!(provider.lifecycle.pays.load(Ordering::SeqCst), 1);
            assert_eq!(sent_credentials(&caller).len(), 2);
        }

        #[tokio::test]
        async fn per_call_limits_override_the_client_and_count_afresh() {
            let answers = || {
                [
                    Err(required(vec![charge("charge-1", "10000")])),
                    Err(required(vec![charge("charge-2", "10000")])),
                    Ok(receipt_result("paid")),
                ]
            };
            let (client, caller, provider) =
                paying_client(answers().into_iter().take(2).chain(answers()));
            let client = client.with_max_payments(1);

            limit_error(client.call_tool(params()).await, PaymentLimit::MaxPayments);
            assert_eq!(provider.paid(), ["charge-1"]);

            client
                .call_tool_with_limits(params(), CallLimits::default().with_max_payments(2))
                .await
                .unwrap();
            assert_eq!(provider.paid(), ["charge-1", "charge-1", "charge-2"]);
            assert_eq!(sent_credentials(&caller).len(), 3);

            // A limit the call leaves unset is the client's.
            let merged = CallLimits::default()
                .with_max_resends(0)
                .or(CallLimits::default()
                    .with_max_payments(1)
                    .with_max_resends(5));
            assert_eq!(
                (merged.max_payments, merged.max_resends),
                (Some(1), Some(0))
            );
        }

        #[tokio::test]
        async fn limits_keep_the_round_cap() {
            let offer = |id| Err(required(vec![charge(id, "10000")]));
            let (client, _, provider) = paying_client([
                offer("charge-1"),
                offer("charge-2"),
                offer("charge-3"),
                offer("charge-4"),
            ]);

            let result = client.with_max_payments(10).call_tool(params()).await;

            assert!(matches!(result, Err(McpClientError::Transport(_))));
            assert_eq!(provider.paid().len(), DEFAULT_MAX_PAYMENT_RETRIES);
        }

        #[tokio::test]
        async fn refused_proof_then_real_charge_is_paid() {
            // The refusal arrives as a JSON-RPC error or as a result's `_meta`.
            for refusal in [
                Err(required(vec![charge("charge-2", "10000")])),
                Ok(required_result(vec![charge("charge-2", "10000")])),
            ] {
                let (client, caller, provider) = paying_client([
                    Err(proof_then_charge()),
                    refusal,
                    Ok(json!({"content": "paid"})),
                ]);

                let result = client.call_tool(params()).await.unwrap();

                assert_eq!(result["content"], "paid");
                assert_eq!(provider.paid(), ["proof-1", "charge-2"]);
                let credentials = sent_credentials(&caller);
                assert_eq!(credentials.len(), 2);
                assert_eq!(credentials[0]["challenge"]["id"], "proof-1");
                assert_eq!(credentials[0]["payload"]["type"], "proof");
                assert_eq!(credentials[1]["challenge"]["id"], "charge-2");
                assert_eq!(credentials[1]["payload"]["type"], "transaction");
                // Every retry repeats the original tool call.
                for call in caller.calls.lock().unwrap().iter() {
                    assert_eq!(call["name"], "paid_tool");
                    assert_eq!(call["arguments"], json!({}));
                }
                assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 1);
                assert_eq!(provider.commits.load(Ordering::SeqCst), 1);
            }
        }

        #[tokio::test]
        async fn accepted_proof_never_pays_the_real_charge() {
            let (client, caller, provider) =
                paying_client([Err(proof_then_charge()), Ok(json!({"content": "credit"}))]);

            let result = client.call_tool(params()).await.unwrap();

            assert_eq!(result["content"], "credit");
            assert_eq!(provider.paid(), ["proof-1"]);
            assert_eq!(sent_credentials(&caller).len(), 1);
            assert_eq!(provider.commits.load(Ordering::SeqCst), 1);
        }

        #[tokio::test]
        async fn reoffered_challenge_resends_the_same_credential() {
            for reoffered in [charge("proof-1", "0"), charge("charge-1", "10000")] {
                let id = reoffered.id.clone();
                // Display fields such as its description don't make it another
                // Challenge.
                let relabeled = reoffered.clone().with_description("try again");
                let outcomes = std::iter::once(Err(required(vec![reoffered.clone()]))).chain(
                    (0..DEFAULT_MAX_PAYMENT_RETRIES)
                        .map(|_| Ok(required_result(vec![relabeled.clone()]))),
                );
                let (client, caller, provider) = paying_client(outcomes);

                let result = client.call_tool(params()).await.unwrap();

                // The last payment requirement is the final answer.
                assert_eq!(result["isError"], true);
                // Signed once, and that Credential resent each round, at most
                // DEFAULT_MAX_PAYMENT_RETRIES times.
                assert_eq!(provider.paid(), [id]);
                let credentials = sent_credentials(&caller);
                assert_eq!(credentials.len(), DEFAULT_MAX_PAYMENT_RETRIES);
                assert!(credentials.iter().all(|sent| *sent == credentials[0]));
                assert_eq!(
                    caller.calls.lock().unwrap().len(),
                    DEFAULT_MAX_PAYMENT_RETRIES + 1
                );
                assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 1);
                assert_eq!(provider.commits.load(Ordering::SeqCst), 0);
            }
        }

        /// The Credential for amount 4 doesn't answer the same Challenge ID
        /// asking for 5, or paying someone else: it isn't resent, and the new
        /// terms aren't paid.
        #[tokio::test]
        async fn reoffered_challenge_with_other_terms_stops() {
            let paid = charge("charge-1", "4");
            let mut recipient = paid.clone();
            let mut request = recipient.request.decode_value().unwrap();
            request["recipient"] = json!("0x0000000000000000000000000000000000000001");
            recipient.request = Base64UrlJson::from_value(&request).unwrap();
            for offer in [charge("charge-1", "5"), recipient] {
                for as_error in [false, true] {
                    let refusal = || {
                        if as_error {
                            Err(required(vec![offer.clone()]))
                        } else {
                            Ok(required_result(vec![offer.clone()]))
                        }
                    };
                    let (client, caller, provider) = paying_client([
                        Err(required(vec![paid.clone()])),
                        refusal(),
                        refusal(),
                        refusal(),
                    ]);

                    let error = client.call_tool(params()).await.unwrap_err();

                    assert!(
                        matches!(
                            &error,
                            McpClientError::Payment(MppError::InvalidChallenge {
                                id: Some(id),
                                reason: Some(reason),
                            }) if id == "charge-1" && reason.contains("different payment terms")
                        ),
                        "{error:?}"
                    );
                    assert_eq!(provider.paid(), ["charge-1"]);
                    assert_eq!(sent_credentials(&caller).len(), 1);
                    assert_eq!(caller.calls.lock().unwrap().len(), 2);
                    assert_eq!(provider.commits.load(Ordering::SeqCst), 0);
                    assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 1);
                }
            }
        }

        /// The answer to the last Credential the call may send reports changed
        /// terms like an earlier one.
        #[tokio::test]
        async fn other_terms_on_the_last_round_are_reported() {
            let outcomes = (0..DEFAULT_MAX_PAYMENT_RETRIES)
                .map(|_| Err(required(vec![charge("charge-1", "4")])))
                .chain([Ok(required_result(vec![charge("charge-1", "5")]))]);
            let (client, caller, provider) = paying_client(outcomes);

            let error = client.call_tool(params()).await.unwrap_err();

            assert!(
                matches!(
                    &error,
                    McpClientError::Payment(MppError::InvalidChallenge { id: Some(id), .. })
                        if id == "charge-1"
                ),
                "{error:?}"
            );
            assert_eq!(provider.paid(), ["charge-1"]);
            assert_eq!(sent_credentials(&caller).len(), DEFAULT_MAX_PAYMENT_RETRIES);
            assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 1);
        }

        /// Another payable offer beside the changed one doesn't hide it.
        #[tokio::test]
        async fn other_terms_beside_a_new_challenge_stop() {
            for offers in [
                vec![charge("charge-1", "5"), charge("charge-2", "4")],
                vec![charge("charge-2", "4"), charge("charge-1", "5")],
            ] {
                let (client, caller, provider) = paying_client([
                    Err(required(vec![charge("charge-1", "4")])),
                    Err(required(offers)),
                ]);

                let error = client.call_tool(params()).await.unwrap_err();

                assert!(
                    matches!(
                        error,
                        McpClientError::Payment(MppError::InvalidChallenge { .. })
                    ),
                    "{error:?}"
                );
                assert_eq!(provider.paid(), ["charge-1"]);
                assert_eq!(caller.calls.lock().unwrap().len(), 2);
            }
        }

        #[tokio::test]
        async fn reoffered_push_paid_challenge_with_other_terms_reports_its_transaction() {
            for sends in [1, DEFAULT_MAX_PAYMENT_RETRIES] {
                let outcomes = (0..sends)
                    .map(|_| Err(required(vec![charge("charge-1", "4")])))
                    .chain([Err(required(vec![charge("charge-1", "5")]))]);
                let caller = TestCaller::new(outcomes);
                // Pays with a hash Credential.
                let provider = TestProvider::new();
                let client = McpClient::new(caller.clone(), provider.clone(), context());

                let error = client.call_tool(params()).await.unwrap_err();

                assert!(
                    matches!(
                        &error,
                        McpClientError::Payment(MppError::PaymentOutcomeUnknown { transaction_hash })
                            if transaction_hash == "test-proof"
                    ),
                    "{error:?}"
                );
                assert_eq!(caller.calls.lock().unwrap().len(), sends + 1);
                assert_eq!(provider.lifecycle.pays.load(Ordering::SeqCst), 1);
            }
        }

        /// The same body's digest in the other form is the same Challenge; the
        /// digest of another body is not.
        #[tokio::test]
        async fn respelled_digest_is_resent_and_another_is_not() {
            let digest = crate::body_digest::compute(b"body");
            let bare = digest.replacen("=:", "=", 1);
            let bare = bare.strip_suffix(':').unwrap().to_owned();
            assert_ne!(bare, digest);
            let bound = |digest: &str| charge("charge-1", "4").with_digest(digest);
            for (offer, resent) in [
                (bound(&bare), true),
                (bound(&crate::body_digest::compute(b"other")), false),
                (charge("charge-1", "4"), false),
            ] {
                let (client, caller, provider) = paying_client([
                    Err(required(vec![bound(&digest)])),
                    Err(required(vec![offer])),
                    Ok(json!({"content": "paid"})),
                ]);

                let result = client.call_tool(params()).await;

                assert_eq!(result.is_ok(), resent);
                assert_eq!(provider.paid(), ["charge-1"]);
                assert_eq!(sent_credentials(&caller).len(), 1 + usize::from(resent));
            }
        }

        #[tokio::test]
        async fn session_open_reoffered_with_other_terms_is_kept_unless_acknowledged() {
            let session_in = |realm: &str, amount: &str, accepted: &str| {
                let request = json!({
                    "amount": amount,
                    "methodDetails": {
                        "sessionSnapshot": {"channelId": "0xAB", "acceptedCumulative": accepted}
                    }
                });
                PaymentChallenge::new(
                    "session-1",
                    realm,
                    "tempo",
                    "session",
                    Base64UrlJson::from_value(&request).unwrap(),
                )
            };
            for (offer, acknowledged) in [
                (session_in(REALM, "2", "0"), false),
                (session_in(REALM, "2", "1"), true),
                // Another realm can't acknowledge the open.
                (session_in("other.example.com", "1", "1"), false),
            ] {
                let caller = TestCaller::new([
                    Err(required(vec![session_in(REALM, "1", "0")])),
                    Err(required(vec![offer])),
                ]);
                let provider = TestProvider {
                    opens: true,
                    ..TestProvider::new()
                };
                let client = McpClient::new(caller.clone(), provider.clone(), context());

                let error = client.call_tool(params()).await.unwrap_err();

                let McpClientError::Payment(error) = error else {
                    panic!("{error:?}");
                };
                assert_eq!(
                    matches!(error, MppError::InvalidChallenge { .. }),
                    acknowledged
                );
                assert_eq!(
                    matches!(error, MppError::SessionPaymentOutcomeUnknown { .. }),
                    !acknowledged
                );
                let lifecycle = &provider.lifecycle;
                assert_eq!(lifecycle.pays.load(Ordering::SeqCst), 1);
                assert_eq!(lifecycle.rollbacks.load(Ordering::SeqCst), 0);
                assert_eq!(
                    lifecycle.commits.load(Ordering::SeqCst),
                    usize::from(acknowledged)
                );
            }
        }

        #[tokio::test]
        async fn reoffered_session_challenge_with_other_terms_stops() {
            let session = |amount: &str, snapshot: &str| {
                PaymentChallenge::new(
                    "session-1",
                    REALM,
                    "tempo",
                    "session",
                    Base64UrlJson::from_value(&json!({
                        "amount": amount,
                        "methodDetails": {"sessionSnapshot": {"acceptedCumulative": snapshot}}
                    }))
                    .unwrap(),
                )
            };
            // The session snapshot advances between offers of one Challenge.
            for (offer, resent) in [(session("1", "7"), true), (session("2", "0"), false)] {
                let caller = TestCaller::new([
                    Err(required(vec![session("1", "0")])),
                    Err(required(vec![offer])),
                    Ok(json!({"content": "paid"})),
                ]);
                let provider = TestProvider::new();
                let client = McpClient::new(caller.clone(), provider.clone(), context());

                let result = client.call_tool(params()).await;

                assert_eq!(result.is_ok(), resent);
                assert_eq!(
                    matches!(
                        result,
                        Err(McpClientError::Payment(MppError::InvalidChallenge { .. }))
                    ),
                    !resent
                );
                assert_eq!(sent_credentials(&caller).len(), 1 + usize::from(resent));
                assert_eq!(provider.lifecycle.pays.load(Ordering::SeqCst), 1);
            }
        }

        #[tokio::test]
        async fn resent_credential_accepted_is_committed_once() {
            let (client, caller, provider) = paying_client([
                Err(required(vec![charge("charge-1", "10000")])),
                Err(required(vec![charge("charge-1", "10000")])),
                Ok(json!({"content": "paid"})),
            ]);

            let result = client.call_tool(params()).await.unwrap();

            assert_eq!(result["content"], "paid");
            assert_eq!(provider.paid(), ["charge-1"]);
            let credentials = sent_credentials(&caller);
            assert_eq!(credentials.len(), 2);
            assert_eq!(credentials[0], credentials[1]);
            assert_eq!(provider.commits.load(Ordering::SeqCst), 1);
            assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 0);
        }

        #[tokio::test]
        async fn new_challenge_with_the_same_fields_is_paid() {
            // A new id is a new Challenge, even with every other field equal.
            let (client, caller, provider) = paying_client([
                Err(required(vec![charge("charge-1", "100")])),
                Err(required(vec![charge("charge-2", "100")])),
                Ok(json!({"content": "paid"})),
            ]);

            let result = client.call_tool(params()).await.unwrap();

            assert_eq!(result["content"], "paid");
            assert_eq!(provider.paid(), ["charge-1", "charge-2"]);
            assert_eq!(sent_credentials(&caller).len(), 2);
            assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 1);
            assert_eq!(provider.commits.load(Ordering::SeqCst), 1);
        }

        #[tokio::test]
        async fn rejection_other_than_payment_required_is_final() {
            // A 410 offering a new Challenge after payment is not paid.
            let gone = PaymentErrorDetails::session("channel-not-found").with_status(410);
            let (client, caller, provider) = paying_client([
                Err(required(vec![charge("charge-1", "10000")])),
                Ok(problem_result(&[charge("charge-2", "10000")], gone)),
                Ok(json!({"content": "paid twice"})),
            ]);

            let result = client.call_tool(params()).await.unwrap();

            assert_eq!(
                result["_meta"][PAYMENT_REQUIRED_META_KEY]["httpStatus"],
                410
            );
            assert_eq!(provider.paid(), ["charge-1"]);
            assert_eq!(sent_credentials(&caller).len(), 1);
            assert_eq!(caller.calls.lock().unwrap().len(), 2);
            assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 1);
        }

        #[tokio::test]
        async fn unpaid_server_error_is_not_paid() {
            // Only a payment requirement starts the first round too.
            let (client, caller, provider) = paying_client([Ok(problem_result(
                &[charge("charge-1", "10000")],
                internal_payment_error(),
            ))]);

            let result = client.call_tool(params()).await.unwrap();

            assert_eq!(result["isError"], true);
            assert!(provider.paid().is_empty());
            assert_eq!(caller.calls.lock().unwrap().len(), 1);
        }

        #[tokio::test]
        async fn refusal_without_payable_challenge_is_final() {
            // A definitive rejection without challenges is returned as is.
            let (client, caller, provider) =
                paying_client([Err(proof_then_charge()), Err(transport_error(true))]);
            let error = client.call_tool(params()).await.unwrap_err();
            assert!(matches!(error, McpClientError::Transport(_)));
            assert_eq!(provider.paid(), ["proof-1"]);
            assert_eq!(caller.calls.lock().unwrap().len(), 2);

            // So is a refusal offering only challenges the provider cannot pay.
            let stripe = PaymentChallenge::new(
                "stripe-1",
                REALM,
                "stripe",
                "charge",
                Base64UrlJson::from_value(&json!({"amount": "100"})).unwrap(),
            );
            let (client, caller, provider) =
                paying_client([Err(proof_then_charge()), Ok(required_result(vec![stripe]))]);
            let result = client.call_tool(params()).await.unwrap();
            assert_eq!(result["isError"], true);
            assert_eq!(provider.paid(), ["proof-1"]);
            assert_eq!(caller.calls.lock().unwrap().len(), 2);
        }

        #[tokio::test]
        async fn endless_new_challenges_stop_at_the_retry_limit() {
            let outcomes = (0..=DEFAULT_MAX_PAYMENT_RETRIES)
                .map(|n| Err(required(vec![charge(&format!("charge-{n}"), "100")])));
            let (client, caller, provider) = paying_client(outcomes);

            let error = client.call_tool(params()).await.unwrap_err();

            assert!(matches!(error, McpClientError::Transport(_)));
            let expected: Vec<_> = (0..DEFAULT_MAX_PAYMENT_RETRIES)
                .map(|n| format!("charge-{n}"))
                .collect();
            assert_eq!(provider.paid(), expected);
            assert_eq!(
                caller.calls.lock().unwrap().len(),
                DEFAULT_MAX_PAYMENT_RETRIES + 1
            );
        }

        #[tokio::test]
        async fn new_round_challenge_over_the_spending_cap_is_not_paid() {
            let (client, caller, provider) = paying_client([
                Err(proof_then_charge()),
                Err(required(vec![charge("charge-2", "20000")])),
            ]);

            let error = client.call_tool(params()).await.unwrap_err();

            assert!(matches!(error, McpClientError::Transport(_)));
            assert_eq!(provider.paid(), ["proof-1"]);
            assert_eq!(caller.calls.lock().unwrap().len(), 2);
            // The refused proof is rolled back, not only abandoned.
            assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 1);
            assert_eq!(provider.abandons.load(Ordering::SeqCst), 0);
            assert_eq!(provider.commits.load(Ordering::SeqCst), 0);
        }

        #[tokio::test]
        async fn new_round_proof_for_another_realm_is_not_signed() {
            let (client, caller, provider) = paying_client([
                Err(proof_then_charge()),
                Err(required(vec![charge_in(
                    "proof-2",
                    "other.example.com",
                    "0",
                )])),
            ]);

            let error = client.call_tool(params()).await.unwrap_err();

            assert!(matches!(error, McpClientError::Payment(_)));
            assert_eq!(provider.paid(), ["proof-1"]);
            assert_eq!(caller.calls.lock().unwrap().len(), 2);
            // The refused proof is rolled back, not only abandoned.
            assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 1);
            assert_eq!(provider.abandons.load(Ordering::SeqCst), 0);
            assert_eq!(provider.commits.load(Ordering::SeqCst), 0);
        }

        #[tokio::test]
        async fn expired_new_round_challenge_is_not_paid() {
            let mut expired = charge("charge-2", "10000");
            expired.expires = Some("2020-01-01T00:00:00Z".to_owned());
            let (client, caller, provider) =
                paying_client([Err(proof_then_charge()), Err(required(vec![expired]))]);

            let error = client.call_tool(params()).await.unwrap_err();

            assert!(matches!(error, McpClientError::Payment(_)));
            assert_eq!(provider.paid(), ["proof-1"]);
            assert_eq!(caller.calls.lock().unwrap().len(), 2);
            // The refused proof is rolled back, not only abandoned.
            assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 1);
            assert_eq!(provider.abandons.load(Ordering::SeqCst), 0);
            assert_eq!(provider.commits.load(Ordering::SeqCst), 0);
        }

        /// `problem` offering `challenges` in a tool result, as
        /// [`payment_required_error_with_problem`](crate::mcp::payment_required_error_with_problem)
        /// builds a server's payment requirement.
        fn problem_result(challenges: &[PaymentChallenge], problem: PaymentErrorDetails) -> Value {
            let mut data = crate::mcp::payment_required_error_with_problem(&challenges[0], problem)
                .data
                .unwrap();
            data.challenges = challenges.to_vec();
            json!({"_meta": {PAYMENT_REQUIRED_META_KEY: data}, "isError": true})
        }

        fn internal_payment_error() -> PaymentErrorDetails {
            PaymentErrorDetails::core("internal-payment-error").with_status(500)
        }

        /// A paid call answered with a reverted transaction, as mppx's charge
        /// server reports it, ends the call: a fresh payment would most
        /// likely revert too, so the Credential is rolled back and nothing
        /// is paid again.
        #[tokio::test]
        async fn reverted_transaction_after_payment_is_not_paid_again() {
            let mut reverted = problem_result(
                &[charge("charge-2", "10000")],
                PaymentErrorDetails::core("verification-failed").with_status(402),
            );
            reverted["_meta"][PAYMENT_REQUIRED_META_KEY]["problem"]["details"] =
                json!({"revertedTransaction": "0x11de"});
            let (client, caller, provider) = paying_client([
                Err(required(vec![charge("charge-1", "10000")])),
                Ok(reverted),
                Ok(json!({"content": "paid twice"})),
            ]);

            let result = client.call_tool(params()).await.unwrap();

            assert_eq!(result["isError"], true);
            assert_eq!(provider.paid(), ["charge-1"]);
            assert_eq!(sent_credentials(&caller).len(), 1);
            assert_eq!(caller.calls.lock().unwrap().len(), 2);
            assert_eq!(provider.commits.load(Ordering::SeqCst), 0);
            assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 1);
        }

        /// The same answer to a call this client paid nothing for, such as one
        /// carrying the caller's own Credential, gets a fresh Challenge paid,
        /// as in the HTTP client.
        #[tokio::test]
        async fn reverted_transaction_before_payment_is_paid() {
            let mut reverted = problem_result(
                &[charge("charge-1", "10000")],
                PaymentErrorDetails::core("verification-failed").with_status(402),
            );
            reverted["_meta"][PAYMENT_REQUIRED_META_KEY]["problem"]["details"] =
                json!({"revertedTransaction": "0x11de"});
            let (client, caller, provider) =
                paying_client([Ok(reverted), Ok(json!({"content": "paid"}))]);

            let result = client.call_tool(params()).await.unwrap();

            assert_eq!(result["content"], "paid");
            assert_eq!(provider.paid(), ["charge-1"]);
            assert_eq!(caller.calls.lock().unwrap().len(), 2);
            assert_eq!(provider.commits.load(Ordering::SeqCst), 1);
        }

        #[tokio::test]
        async fn server_error_result_after_payment_is_returned_without_paying_again() {
            let (client, caller, provider) = paying_client([
                Err(required(vec![charge("charge-1", "10000")])),
                Ok(problem_result(
                    &[charge("charge-2", "10000")],
                    internal_payment_error(),
                )),
                Ok(json!({"content": "paid twice"})),
            ]);

            let result = client.call_tool(params()).await.unwrap();

            assert_eq!(result["isError"], true);
            assert_eq!(
                result["_meta"][PAYMENT_REQUIRED_META_KEY]["httpStatus"],
                500
            );
            assert_eq!(provider.paid(), ["charge-1"]);
            let credentials = sent_credentials(&caller);
            assert_eq!(credentials.len(), 1);
            assert_eq!(credentials[0]["payload"]["type"], "transaction");
            assert_eq!(caller.calls.lock().unwrap().len(), 2);
            // The pull payment may have settled: it is neither committed nor
            // rolled back, as the HTTP client treats a 5xx.
            assert_eq!(provider.commits.load(Ordering::SeqCst), 0);
            assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 0);
            assert_eq!(provider.abandons.load(Ordering::SeqCst), 1);
        }

        /// payment-outcome-unknown answering a paid call: the payment may
        /// still settle, so nothing is paid again or rolled back, whether or
        /// not the answer offers a Challenge.
        #[tokio::test]
        async fn outcome_unknown_after_payment_is_returned_without_paying_again() {
            let outcome_unknown =
                PaymentErrorDetails::core("payment-outcome-unknown").with_status(402);
            let built = {
                let data = crate::mcp::payment_required_error_with_problem(
                    &charge("charge-1", "10000"),
                    outcome_unknown.clone(),
                )
                .data
                .unwrap();
                json!({"_meta": {PAYMENT_REQUIRED_META_KEY: data}, "isError": true})
            };
            let offering = problem_result(&[charge("charge-2", "10000")], outcome_unknown);
            for answer in [built, offering] {
                let (client, caller, provider) = paying_client([
                    Err(required(vec![charge("charge-1", "10000")])),
                    Ok(answer),
                    Ok(json!({"content": "paid twice"})),
                ]);

                let result = client.call_tool(params()).await.unwrap();

                assert_eq!(result["isError"], true);
                assert_eq!(provider.paid(), ["charge-1"]);
                assert_eq!(sent_credentials(&caller).len(), 1);
                assert_eq!(caller.calls.lock().unwrap().len(), 2);
                assert_eq!(provider.commits.load(Ordering::SeqCst), 0);
                assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 0);
            }
        }

        fn invalid_challenge() -> PaymentErrorDetails {
            PaymentErrorDetails::core("invalid-challenge").with_status(402)
        }

        /// `invalid_challenge` offering `offer`, in a tool result and in a
        /// JSON-RPC error.
        fn invalid_challenge_answers(offer: &PaymentChallenge) -> [Result<Value, TestError>; 2] {
            let error = crate::mcp::payment_required_error_with_problem(offer, invalid_challenge());
            let answer = crate::mcp::error_payment_answer(&serde_json::to_value(error).unwrap());
            [
                Ok(problem_result(
                    std::slice::from_ref(offer),
                    invalid_challenge(),
                )),
                Err(TestError {
                    answer: Some(answer),
                    ..required(vec![offer.clone()])
                }),
            ]
        }

        /// invalid-challenge answering a paid call can mean that payment
        /// settled: neither the Challenge it offers is paid nor the
        /// Credential resent, and the error names the paid Challenge.
        #[tokio::test]
        async fn invalid_challenge_after_payment_is_not_paid_again() {
            for offer in [charge("charge-2", "10000"), charge("charge-1", "10000")] {
                for refusal in invalid_challenge_answers(&offer) {
                    let (client, caller, provider) = paying_client([
                        Err(required(vec![charge("charge-1", "10000")])),
                        refusal,
                        Ok(json!({"content": "paid twice"})),
                    ]);

                    let error = client.call_tool(params()).await.unwrap_err();

                    assert!(
                        matches!(
                            &error,
                            McpClientError::Payment(MppError::UnknownPaymentOutcome {
                                reference: Some(id)
                            }) if id == "charge-1"
                        ),
                        "{error:?}"
                    );
                    assert_eq!(provider.paid(), ["charge-1"]);
                    assert_eq!(sent_credentials(&caller).len(), 1);
                    assert_eq!(caller.calls.lock().unwrap().len(), 2);
                    // It may have settled: neither committed nor rolled back.
                    assert_eq!(provider.commits.load(Ordering::SeqCst), 0);
                    assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 0);
                    assert_eq!(provider.abandons.load(Ordering::SeqCst), 1);
                }
            }
        }

        #[tokio::test]
        async fn invalid_challenge_on_the_last_round_reports_the_payment() {
            let refusals = (1..=DEFAULT_MAX_PAYMENT_RETRIES)
                .map(|n| Err(required(vec![charge(&format!("charge-{n}"), "100")])));
            let [last, _] = invalid_challenge_answers(&charge("charge-9", "100"));
            let (client, caller, provider) = paying_client(refusals.chain(std::iter::once(last)));

            let error = client.call_tool(params()).await.unwrap_err();

            let last_paid = format!("charge-{DEFAULT_MAX_PAYMENT_RETRIES}");
            assert!(
                matches!(
                    &error,
                    McpClientError::Payment(MppError::UnknownPaymentOutcome {
                        reference: Some(id)
                    }) if *id == last_paid
                ),
                "{error:?}"
            );
            assert_eq!(provider.paid().len(), DEFAULT_MAX_PAYMENT_RETRIES);
            assert_eq!(
                caller.calls.lock().unwrap().len(),
                DEFAULT_MAX_PAYMENT_RETRIES + 1
            );
            assert_eq!(provider.abandons.load(Ordering::SeqCst), 1);
        }

        /// Nothing was sent yet, so there is no payment to reconcile.
        #[tokio::test]
        async fn invalid_challenge_before_any_payment_is_paid() {
            for refusal in invalid_challenge_answers(&charge("charge-1", "10000")) {
                let (client, _, provider) =
                    paying_client([refusal, Ok(json!({"content": "paid"}))]);

                let result = client.call_tool(params()).await.unwrap();

                assert_eq!(result["content"], "paid");
                assert_eq!(provider.paid(), ["charge-1"]);
                assert_eq!(provider.commits.load(Ordering::SeqCst), 1);
            }
        }

        #[tokio::test]
        async fn invalid_challenge_after_a_push_payment_reports_its_transaction() {
            let [refusal, _] = invalid_challenge_answers(&charge("charge-2", "10000"));
            let caller = TestCaller::new([Err(payment_error(true)), refusal]);
            // Pays with a hash Credential.
            let provider = TestProvider::new();
            let client = McpClient::new(caller, provider.clone(), context());

            let error = client.call_tool(params()).await.unwrap_err();

            assert!(
                matches!(
                    &error,
                    McpClientError::Payment(MppError::PaymentOutcomeUnknown { transaction_hash })
                        if transaction_hash == "test-proof"
                ),
                "{error:?}"
            );
            assert_eq!(provider.lifecycle.pays.load(Ordering::SeqCst), 1);
        }

        #[tokio::test]
        async fn invalid_challenge_ends_a_session_call_without_resending() {
            let session = PaymentChallenge::new(
                "session-1",
                REALM,
                "tempo",
                "session",
                Base64UrlJson::from_value(&json!({"amount": "1"})).unwrap(),
            );
            for opens in [false, true] {
                // The same Challenge again, which is otherwise resent.
                let [refusal, _] = invalid_challenge_answers(&session);
                let caller = TestCaller::new([Err(required(vec![session.clone()])), refusal]);
                let provider = TestProvider {
                    opens,
                    ..TestProvider::new()
                };
                let client = McpClient::new(caller.clone(), provider.clone(), context());

                let result = client.call_tool(params()).await;

                // An open the answer does not acknowledge is kept to reconcile.
                assert_eq!(
                    matches!(
                        result,
                        Err(McpClientError::Payment(
                            MppError::SessionPaymentOutcomeUnknown { .. }
                        ))
                    ),
                    opens
                );
                assert_eq!(result.is_ok(), !opens);
                assert_eq!(caller.calls.lock().unwrap().len(), 2);
                assert_eq!(provider.lifecycle.pays.load(Ordering::SeqCst), 1);
                assert_eq!(
                    provider.lifecycle.rollbacks.load(Ordering::SeqCst),
                    usize::from(!opens)
                );
            }
        }

        #[tokio::test]
        async fn server_error_after_payment_is_raised_without_paying_again() {
            let server_error = TestError {
                challenges: Some(vec![charge("charge-2", "10000")]),
                definitive: true,
                answer: Some(PaymentAnswer::ServerError),
                message: "internal-payment-error",
            };
            let (client, caller, provider) = paying_client([
                Err(required(vec![charge("charge-1", "10000")])),
                Err(server_error),
                Ok(json!({"content": "paid twice"})),
            ]);

            let error = client.call_tool(params()).await.unwrap_err();

            assert!(matches!(
                error,
                McpClientError::Transport(TestError {
                    message: "internal-payment-error",
                    ..
                })
            ));
            assert_eq!(provider.paid(), ["charge-1"]);
            assert_eq!(sent_credentials(&caller).len(), 1);
            assert_eq!(caller.calls.lock().unwrap().len(), 2);
            assert_eq!(provider.commits.load(Ordering::SeqCst), 0);
            assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 0);
            assert_eq!(provider.abandons.load(Ordering::SeqCst), 1);
        }

        #[tokio::test]
        async fn definitive_refusal_offering_a_new_challenge_is_paid() {
            for refusal in [
                Ok(problem_result(
                    &[charge("charge-2", "10000")],
                    PaymentErrorDetails::core("credit_insufficient"),
                )),
                Err(required(vec![charge("charge-2", "10000")])),
            ] {
                let (client, caller, provider) = paying_client([
                    Err(proof_then_charge()),
                    refusal,
                    Ok(json!({"content": "paid"})),
                ]);

                let result = client.call_tool(params()).await.unwrap();

                assert_eq!(result["content"], "paid");
                assert_eq!(provider.paid(), ["proof-1", "charge-2"]);
                assert_eq!(sent_credentials(&caller).len(), 2);
                assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 1);
                assert_eq!(provider.commits.load(Ordering::SeqCst), 1);
            }
        }
    }

    #[tokio::test]
    async fn refused_settled_payment_is_not_followed_by_another() {
        // TestProvider pays with a broadcast hash: its funds already moved.
        let mut next = challenge();
        next.id = "challenge-2".to_owned();
        let caller = TestCaller::new([
            Err(payment_error(true)),
            Ok(payment_required_result(vec![
                serde_json::to_value(next).unwrap()
            ])),
        ]);
        let provider = TestProvider::new();
        let client = McpClient::new(caller.clone(), provider.clone(), context());

        // As in mppx, the push payment's hash comes back to reconcile.
        let error = client.call_tool(params()).await.unwrap_err();

        assert!(
            matches!(
                error,
                McpClientError::Payment(MppError::PaymentOutcomeUnknown { .. })
            ),
            "{error}"
        );
        assert_eq!(provider.lifecycle.pays.load(Ordering::SeqCst), 1);
        assert_eq!(caller.calls.lock().unwrap().len(), 2);
    }
}
