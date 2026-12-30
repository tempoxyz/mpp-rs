//! The HTTP 402 payment flow shared by [`Fetch`](super::Fetch) and
//! [`PaymentMiddleware`](super::PaymentMiddleware).

use std::collections::HashSet;
use std::fmt::Display;
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};
use std::time::Duration;

use reqwest::header::{
    HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE, HOST, WWW_AUTHENTICATE,
};
use reqwest::{Method, Request, Response, StatusCode};
use time::OffsetDateTime;

use super::accept_payment_policy::AcceptPaymentPolicy;
use super::challenge_selection::{
    expired_payment_error, select_supported_challenge, with_available_methods,
    with_rejection_reasons, ChallengeSelectionError,
};
use super::error::HttpError;
use super::events::{
    ChallengeReceivedContext, ClientEvent, ClientEvents, CredentialCreatedContext,
    PaymentFailedContext, PaymentFailureReason, PaymentResponseContext,
};
use super::on_challenge::{self, Approval};
use super::payment_lifecycle::{
    transition, Event, PaymentLifecycle, ProblemKind, Reason, State, TransitionError,
};
use super::provider::{PaymentContext, PaymentProvider, PendingPayment};
use crate::error::MppError;
use crate::protocol::core::accept_payment::ACCEPT_PAYMENT_HEADER;
use crate::protocol::core::challenge::constant_time_eq;
use crate::protocol::core::headers::{parse_received_authorization, MAX_AUTHORIZATION_LEN};
use crate::protocol::core::{
    extract_payment_scheme, format_authorization, members, parse_payable_challenges,
    PaymentChallenge, PaymentCredential, Receipt, PAYMENT_AUTHORIZATION_HEADER, PAYMENT_SCHEME,
};

/// Sends the requests of a payment flow.
///
/// Implement this to run the HTTP 402 payment flow over a transport other
/// than a [`reqwest::Client`], such as a host application's HTTP stack. See
/// [`send_with_exchange`].
pub trait Exchange: Send {
    /// Error of a request that could not be sent.
    type Error: Display + Send;

    /// Restricts server challenges before provider preparation and after preparation.
    /// Prepaid credentials are controlled separately by [`Self::allows_prepaid`].
    ///
    /// The default rejects custom credential headers because a caller-owned
    /// client may forward them across redirects. Only override this restriction
    /// when the transport enforces its own redirect-safe credential handling.
    fn check_challenge(&self, challenge: &PaymentChallenge) -> Result<(), HttpError> {
        if challenge.credential_header() == "Authorization" {
            Ok(())
        } else {
            Err(HttpError::UnsafeCredentialHeader)
        }
    }

    /// Whether the provider may prepare a credential before a server challenge.
    ///
    /// Defaults to true. Return false to skip
    /// [`PaymentProvider::prepaid_credential`] entirely, for example when the
    /// transport only admits charge challenges and cannot prepare session vouchers.
    fn allows_prepaid(&self) -> bool {
        true
    }

    /// Whether [`send`](Self::send) delivers the request body as given.
    ///
    /// Defaults to true, so a Challenge whose `digest` binds another body is
    /// refused, as mppx does. A transport that rewrites the body (compressing,
    /// re-encoding or signing it) returns false: its server binds the bytes it
    /// receives, so the flow does not check `digest`, as for a streamed body
    /// it cannot read.
    fn sends_body_unchanged(&self) -> bool {
        true
    }

    /// Whether the last [`send`](Self::send) that failed did so before the
    /// request left, such as an identity prover refusing it, so the server
    /// cannot have seen its Credential. Defaults to false: a failed send may
    /// have reached the server.
    fn unsent(&self) -> bool {
        false
    }

    /// Caller-configured client available for session management requests.
    fn http_client(&self) -> Option<reqwest::Client> {
        None
    }

    /// Whether the request sent to `request_url` was redirected before
    /// `response` arrived.
    ///
    /// A redirected non-GET/HEAD request may have become a GET (301/302/303),
    /// so the flow refuses to pay it automatically. reqwest keeps no redirect
    /// history, so the default treats any change of URL (ignoring the
    /// fragment) as a redirect. It cannot see a redirect back to the same URL;
    /// disable redirects on the client to rule those out. Override this when
    /// the transport knows: return `false` when it never follows redirects
    /// (so a URL rewritten below the flow is still paid), or `true` when its
    /// recorded redirect history shows a hop, including a same-URL one.
    fn redirected(&self, request_url: &reqwest::Url, response: &Response) -> bool {
        !same_resource(request_url, response.url())
    }

    /// Called with the `402` response and the Challenge the flow is about to
    /// pay, before the credential is created.
    ///
    /// Identity provers use it to prepare proofs for the paid retry. Defaults
    /// to doing nothing; an error stops the flow before paying.
    fn prepare_challenge(
        &mut self,
        response: &Response,
        challenge: &PaymentChallenge,
    ) -> impl Future<Output = Result<(), HttpError>> + Send {
        let _ = (response, challenge);
        std::future::ready(Ok(()))
    }

    /// Sends `request` and returns its response.
    fn send(
        &mut self,
        request: Request,
    ) -> impl Future<Output = Result<Response, Self::Error>> + Send;
}

/// Failure of a payment flow.
#[derive(Debug)]
pub enum FlowError<E> {
    /// The payment could not be made or reconciled.
    Payment(HttpError),
    /// A request could not be sent.
    Send(E),
}

impl<E> From<HttpError> for FlowError<E> {
    fn from(error: HttpError) -> Self {
        Self::Payment(error)
    }
}

/// Outcome of a request sent with a credential prepared before any `402`.
enum Prepaid {
    /// The server answered the paid request.
    Answered(Response),
    /// The server asked for payment again; this is the unpaid request's response.
    Unpaid(Response),
}

/// Sends `request` through `exchange`, paying any `402 Payment Required`
/// answer with `provider` and repeating the request with the credential.
///
/// The returned response is the last one `exchange` produced. Request
/// failures are returned as [`FlowError::Send`] with the exchange's own error,
/// so callers keep its retry and delivery classification.
///
/// A payment flow never pays inside the [`Exchange::send`] of another flow
/// that could pay that send's request: for a request it could pay, it fails
/// with [`MppError::InvalidConfig`] before anything is sent, whatever the
/// request, since it would pay with its own provider and limits before the
/// enclosing flow saw the `402`. A flow whose policy never pays its request
/// leaves payment to flows below it. This covers a `PaymentMiddleware` later in the
/// same chain, and any request a middleware or exchange below the flow pays
/// while it waits on that send, such as a handler called in process that pays
/// an upstream API. Pay such a request from a task spawned with
/// `tokio::spawn`, which does not inherit the flow. Provider and event
/// callbacks and identity provers run outside the mark and are not affected.
pub async fn send_with_exchange<P: PaymentProvider, X: Exchange>(
    exchange: &mut X,
    request: Request,
    provider: &P,
    policy: &AcceptPaymentPolicy,
    events: &ClientEvents,
    max_payment_retries: usize,
) -> Result<Response, FlowError<X::Error>> {
    PaymentFlow {
        provider,
        policy,
        events,
        max_payment_retries,
        waiting: None,
        require_https: crate::https::required(),
    }
    .run(exchange, request, None)
    .await
}

/// Set by an exchange while its send waits with nothing in flight, such as
/// identity provers refreshing a proof after a `401` before a paid attempt
/// leaves again. A paid attempt dropped while it is set is rolled back, as one
/// whose send failed before it left.
#[derive(Clone, Debug, Default)]
pub(crate) struct Waiting(Arc<AtomicBool>);

impl Waiting {
    /// Marks whether the send now waits with nothing in flight.
    pub(crate) fn set(&self, waiting: bool) {
        self.0.store(waiting, Ordering::SeqCst);
    }

    /// Whether the send waits with nothing in flight.
    pub(crate) fn get(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// Answers `402 Payment Required` responses by paying a challenge and
/// repeating the request with the credential.
pub(crate) struct PaymentFlow<'a, P> {
    pub(crate) provider: &'a P,
    pub(crate) policy: &'a AcceptPaymentPolicy,
    pub(crate) events: &'a ClientEvents,
    pub(crate) max_payment_retries: usize,
    /// The exchange's [`Waiting`] signal, when it can wait before a paid
    /// attempt leaves.
    pub(crate) waiting: Option<Waiting>,
    /// HTTPS-only mode: never send a Credential to a plain `http:` URL
    /// outside loopback.
    pub(crate) require_https: bool,
}

tokio::task_local! {
    /// Set while a payment flow's exchange sends a request. Everything that
    /// runs there in the same task is part of that request, so no payment
    /// flow there may pay: it would pay before the enclosing flow saw the `402`,
    /// outside its provider's limits and callbacks.
    pub(crate) static ENCLOSING_FLOW: bool;
}

/// Starts and runs a future outside any enclosing flow's mark: hooks the
/// client owns, such as identity provers, run there, so a request they pay is
/// their own.
pub(crate) fn unenclosed<F: Future>(start: impl FnOnce() -> F) -> impl Future<Output = F::Output> {
    let future = ENCLOSING_FLOW.sync_scope(false, start);
    ENCLOSING_FLOW.scope(false, future)
}

/// Whether this runs inside the send of a flow that could pay its request.
pub(crate) fn enclosed() -> bool {
    ENCLOSING_FLOW.try_with(|marked| *marked).unwrap_or(false)
}

/// Error of a payment flow that runs inside another flow's send.
fn nested_flow_error() -> HttpError {
    HttpError::Payment(MppError::InvalidConfig(
        "a payment flow cannot send through another payment flow".to_owned(),
    ))
}

/// An exchange whose sends are marked as enclosed by a payment flow when the
/// flow could pay the request (the `bool`). A flow that never pays it leaves
/// payment to a flow below it.
struct Enclosed<'a, X>(&'a mut X, bool);

impl<X: Exchange> Exchange for Enclosed<'_, X> {
    type Error = X::Error;

    fn check_challenge(&self, challenge: &PaymentChallenge) -> Result<(), HttpError> {
        self.0.check_challenge(challenge)
    }

    fn allows_prepaid(&self) -> bool {
        self.0.allows_prepaid()
    }

    fn sends_body_unchanged(&self) -> bool {
        self.0.sends_body_unchanged()
    }

    fn unsent(&self) -> bool {
        self.0.unsent()
    }

    fn http_client(&self) -> Option<reqwest::Client> {
        self.0.http_client()
    }

    fn redirected(&self, request_url: &reqwest::Url, response: &Response) -> bool {
        self.0.redirected(request_url, response)
    }

    fn prepare_challenge(
        &mut self,
        response: &Response,
        challenge: &PaymentChallenge,
    ) -> impl Future<Output = Result<(), HttpError>> + Send {
        self.0.prepare_challenge(response, challenge)
    }

    fn send(
        &mut self,
        request: Request,
    ) -> impl Future<Output = Result<Response, Self::Error>> + Send {
        // A flow that never pays keeps the mark of a flow around it.
        let marked = self.1 || enclosed();
        // Marked while the exchange builds its future too, not only while it runs.
        let send = ENCLOSING_FLOW.sync_scope(marked, || self.0.send(request));
        ENCLOSING_FLOW.scope(marked, send)
    }
}

impl<P: PaymentProvider> PaymentFlow<'_, P> {
    /// Sends `request`, or continues from `initial_response` when the caller
    /// already sent it.
    pub(crate) async fn run<X: Exchange>(
        &self,
        exchange: &mut X,
        mut request: Request,
        initial_response: Option<Response>,
    ) -> Result<Response, FlowError<X::Error>> {
        // Snapshot any caller-set Accept-Payment header before injection.
        let caller_accept = request
            .headers()
            .get_all(ACCEPT_PAYMENT_HEADER)
            .iter()
            .map(|v| v.to_str().ok())
            .collect::<Option<Vec<_>>>()
            .filter(|fields| !fields.is_empty())
            .map(|fields| fields.join(", "));
        let payment_allowed = !matches!(self.policy, AcceptPaymentPolicy::Disabled)
            && if request.headers().contains_key(ACCEPT_PAYMENT_HEADER) {
                caller_accept.as_deref().is_some_and(|value| {
                    crate::protocol::core::accept_payment::parse(value)
                        .is_ok_and(|entries| !entries.is_empty())
                })
            } else {
                self.policy.allows(request.url())
            };
        // Whether this flow could answer a 402 for this request.
        let pays_402 = payment_allowed && self.max_payment_retries > 0;
        // A request this flow could pay, sent inside another flow's send. One
        // it never pays, or a response the caller already has that asks for no
        // payment, goes through as before; a flow with no retries sends it
        // without a prepaid credential (below).
        if pays_402
            && enclosed()
            && initial_response
                .as_ref()
                .is_none_or(|response| response.status() == StatusCode::PAYMENT_REQUIRED)
        {
            return Err(FlowError::Payment(nested_flow_error()));
        }
        let mut exchange = Enclosed(exchange, pays_402);
        let exchange = &mut exchange;
        let provider_accept = self.provider.accept_payment_header();

        // Inject only if the caller didn't set their own header AND the
        // policy permits it. Caller-set headers are never overwritten.
        let mut injected = false;
        if !request.headers().contains_key(ACCEPT_PAYMENT_HEADER)
            && self.policy.allows(request.url())
        {
            if let Some(value) = provider_accept
                .as_deref()
                .and_then(|header| HeaderValue::from_str(header).ok())
            {
                request.headers_mut().append(ACCEPT_PAYMENT_HEADER, value);
                injected = true;
            }
        }

        // The caller's header (if any) wins for retry-time challenge ranking;
        // otherwise fall back to the provider's preferences.
        let ranking_accept = caller_accept.or(provider_accept);

        // A Payment credential the caller attached whose funds already moved:
        // a 402 answering it is not paid again.
        let mut attached_broadcast = attached_broadcast_credential(request.headers());
        // A charge Credential the caller attached, reported if payment-outcome-unknown
        // answers it, as mppx's `initialCharge`.
        let attached_charge = attached_charge_credential(request.headers());
        // A Payment credential the caller attached that can't be read (over
        // the size limit, or not decodable) may carry a payment already made:
        // as mppx does, the server's 402 answering it is final.
        let mut attached_unreadable = attached_unreadable_credential(request.headers());

        // A response to HEAD has no body, so a 402 answering a HEAD that
        // carried a Credential cannot say it was a replay (invalid-challenge).
        // Set while the last request sent is such a HEAD.
        let head = *request.method() == Method::HEAD;
        let mut head_credential_sent = head && carries_payment_credential(request.headers());
        // Decides which Challenge may be paid and when a Credential may be
        // created or sent again, as mppx's `PaymentLifecycle`. Once
        // payment-expired or payment-outcome-unknown answers a Credential this
        // flow sent, only that Credential may be sent again; the lifecycle
        // remembers an unknown outcome, whose payment may still settle, so a
        // request that stops without a settled payment reports it.
        let mut lifecycle = PaymentLifecycle::new(
            carries_payment_credential(request.headers()),
            self.max_payment_retries,
        );

        let retry = request.try_clone();
        // The provider sees the request as the caller built it.
        let payment_context = retry.as_ref().map(|retry| {
            let mut headers = retry.headers().clone();
            if injected {
                headers.remove(ACCEPT_PAYMENT_HEADER);
            }
            PaymentContext {
                http_client: exchange.http_client(),
                url: retry.url().clone(),
                headers,
            }
        });
        // In HTTPS-only mode nothing is paid for a plain HTTP URL; this is
        // the refused origin, for the error.
        let insecure = (self.require_https
            && !crate::https::allows_url(request.url().scheme(), request.url().host_str()))
        .then(|| request.url().origin().ascii_serialization());
        // A Credential the caller attached whose payment already moved funds
        // is sent as attached, never replaced by a prepaid one.
        let prepaid = match (&initial_response, &payment_context) {
            (None, Some(context))
                if payment_allowed
                    && insecure.is_none()
                    && attached_broadcast.is_none()
                    && !attached_unreadable
                    && self.events.on_challenge.is_none()
                    && exchange.allows_prepaid()
                    && !enclosed() =>
            {
                self.provider.prepaid_credential(context.clone()).await
            }
            _ => None,
        };
        // A cached Challenge must still satisfy this caller's realm pins for
        // this request, as a fresh one would before it is paid below.
        let prepaid = prepaid.filter(|(challenge, credential)| {
            let cross_realm = payment_context.as_ref().is_none_or(|context| {
                is_cross_realm_proof_with_trust(
                    challenge,
                    &context.url,
                    &context.headers,
                    self.provider.trusted_tempo_proof_realm(&context.url),
                )
            });
            if cross_realm
                || self
                    .check_challenge(exchange, challenge, ranking_accept.as_deref())
                    .is_err()
            {
                self.provider.abandon_payment(challenge, credential);
                false
            } else {
                true
            }
        });
        let mut resp = match (initial_response, prepaid, &payment_context) {
            (Some(response), _, _) => response,
            (None, Some((challenge, credential)), Some(context)) => match self
                .send_prepaid(
                    exchange,
                    request,
                    retry.as_ref(),
                    context,
                    challenge,
                    credential,
                )
                .await?
            {
                Prepaid::Answered(response) => return Ok(response),
                Prepaid::Unpaid(response) => response,
            },
            _ => exchange.send(request).await.map_err(FlowError::Send)?,
        };

        if resp.status() != StatusCode::PAYMENT_REQUIRED || !payment_allowed {
            return Ok(resp);
        }

        // As mppx does, payment-outcome-unknown answering a Credential the
        // caller attached ends the request: it is not sent again, and its
        // payment may still settle, so it is reported to reconcile. One whose
        // payment already moved funds raises its transaction hash, as below for
        // a 402 that offers a Challenge, while a paid round is allowed. Nothing
        // is sent again here, so this comes before the request is cloned.
        if attached_charge.is_some() || attached_broadcast.is_some() {
            let problem;
            (resp, problem) = read_problem_type(resp).await;
            if outcome_unknown_problem(&problem) {
                // What the lifecycle would do with this answer. Nothing is sent
                // again here, so the answer is only read from it.
                let ended = transition(
                    lifecycle.state(),
                    &Event::Challenge {
                        problem: Some(ProblemKind::OutcomeUnknown),
                        broadcast: attached_broadcast.is_some(),
                    },
                )
                .map_err(payment_error)?;
                if ended.reason == Some(Reason::Broadcast) {
                    if let Some((header, credential)) = attached_broadcast.take() {
                        return Err(self
                            .attached_outcome_unknown(header, credential, resp.status())
                            .await);
                    }
                }
                if matches!(
                    ended.reason,
                    Some(Reason::OutcomeUnknown | Reason::Exhausted)
                ) {
                    if let Some(attached) = attached_charge {
                        return Ok(self.report_attached(attached, resp).await);
                    }
                }
            }
        }

        // Refused before a Challenge is selected, so nothing is signed, as
        // mppx's requireHttps does.
        if let Some(url) = insecure {
            return Err(self
                .fail(
                    None,
                    HttpError::Payment(MppError::Http(format!(
                        "Refusing to send a payment credential to {url}: HTTPS is required."
                    ))),
                )
                .await);
        }

        let (Some(retry), Some(payment_context)) = (retry, payment_context) else {
            return Err(self.fail(None, HttpError::CloneFailed).await);
        };

        // The digest of the body every paid retry sends, as mppx checks a
        // Challenge's `digest` against. `None` for a body that cannot be
        // read without sending it, which is not checked.
        let request_digest = match retry.body() {
            _ if !exchange.sends_body_unchanged() => None,
            None => Some(crate::body_digest::compute(b"")),
            Some(body) => body.as_bytes().map(crate::body_digest::compute),
        };
        // Whether `challenge` binds the body this flow sends, or none. The
        // Challenge of the Credential sent last is not checked again, so
        // that Credential can be sent again.
        let binds_request = |challenge: &PaymentChallenge, sent: Option<&str>| {
            sent.is_some_and(|id| constant_time_eq(id, &challenge.id))
                || challenge.digest.as_deref().is_none_or(|digest| {
                    request_digest.as_deref().is_none_or(|expected| {
                        crate::body_digest::normalize(digest)
                            .is_some_and(|digest| constant_time_eq(&digest, expected))
                    })
                })
        };

        let mut paid_challenge_ids = HashSet::new();
        // Challenges whose Credential was sent and not voided (committed, or
        // left unsettled because the payment may have settled): never paid
        // again by the provider. A Credential rolled back is void.
        let mut unvoided_challenge_ids = HashSet::new();
        // The selected Challenge's id and the Credential that answered it, while
        // the server's 402 to that Credential is being answered.
        let mut previous: Option<(String, PendingPayment<P>)> = None;
        let mut retried_stale_session = false;
        // Methods whose charge Credential reverted on chain: their offers are
        // not paid again for this request.
        let mut reverted_methods: Vec<String> = Vec::new();
        let mut refreshed_after_provider_setup = false;
        loop {
            if resp.status() != StatusCode::PAYMENT_REQUIRED {
                return Ok(resp);
            }

            // The answer to a Credential this flow sent is read for its problem,
            // as mppx does, but not the answer to the last round, which is final
            // whatever it says (below).
            let problem = if previous.is_some() {
                let problem;
                (resp, problem) = read_problem_type(resp).await;
                problem
            } else {
                Problem::NONE
            };
            let round = advance(
                &mut lifecycle,
                Event::Challenge {
                    problem: problem_kind(&problem),
                    broadcast: false,
                },
            )?;
            // A 402 after the last paid round is the server's final answer.
            if round.reason == Some(Reason::Exhausted) {
                break;
            }

            if payment_context.url.origin() != resp.url().origin() {
                reject(previous.take()).await?;
                return Err(self.fail(None, HttpError::CrossOriginRedirect).await);
            }

            // A redirected non-GET/HEAD request may have become a GET
            // (301/302/303) before reaching the challenge. Refuse to guess the
            // method to pay with; the transport says whether it was redirected.
            let method = retry.method();
            if *method != Method::GET
                && *method != Method::HEAD
                && exchange.redirected(&payment_context.url, &resp)
            {
                reject(previous.take()).await?;
                // After a paid retry the request may already have run, so hand
                // back the redirected 402 instead of an error that reads unpaid.
                if round.rounds > 0 {
                    return Ok(resp);
                }
                return Err(self
                    .fail(None, HttpError::RedirectedRequest(method.to_string()))
                    .await);
            }

            // As mppx does: payment-expired answering a Credential this flow
            // sent doesn't say whether it settled, since a paid request sent
            // again after its Challenge expired gets the same answer. Only
            // that Credential may be sent again, for the same Challenge;
            // paying another could pay twice. That holds for the rest of the
            // request: a later answer without the problem doesn't say the
            // Credential failed either. So does payment-outcome-unknown, which
            // offers no Challenge: the payment may still settle. The
            // lifecycle holds both.
            let resend_unknown = outcome_unknown_problem(&problem);
            let expired = round.resend_only;
            // The server's reason, shown when the request stops on a channel
            // open it did not acknowledge.
            let detail = problem.detail().map(str::to_owned);
            // Session Credentials keep their own handling below, which never
            // drops a channel open the server may still submit.
            if let Some((_, pending)) = previous.as_ref().filter(|(_, pending)| {
                matches!(problem, Problem::Reverted { .. })
                    && pending.challenge().intent.as_str() != "session"
            }) {
                let method = pending.challenge().method.as_str();
                if !reverted_methods.iter().any(|reverted| reverted == method) {
                    reverted_methods.push(method.to_owned());
                }
            }
            // Whether an end of the request reports the Credential sent last.
            let report = round.unknown || head_credential_sent;

            let www_auth_values: Vec<&[u8]> = resp
                .headers()
                .get_all(WWW_AUTHENTICATE)
                .iter()
                .map(|v| v.as_bytes())
                .collect();

            if www_auth_values.is_empty() && !resend_unknown {
                if !paid_challenge_ids.is_empty() {
                    return self.stop(previous.take(), report, resp).await;
                }
                reject(previous.take()).await?;
                return Err(self.fail(None, HttpError::MissingChallenge).await);
            }

            // A challenge escaped by an older server is skipped like an
            // unusable offer, before anything is signed.
            let mut legacy_escape = None;
            // As mppx does, payment-outcome-unknown is answered as if it offered
            // again the Challenge of the Credential sent last, whatever it
            // offers: that Credential goes again as it is (below).
            let challenges: Vec<_> = match previous.as_ref().filter(|_| resend_unknown) {
                Some((_, pending)) => vec![pending.challenge().clone()],
                None => parse_payable_challenges(www_auth_values)
                    .into_iter()
                    .filter_map(|result| match result {
                        Ok(challenge) => Some(challenge),
                        Err(error) if error.is_legacy_unicode_escape() => {
                            legacy_escape.get_or_insert(error);
                            None
                        }
                        Err(_) => None,
                    })
                    .collect(),
            };
            // A Credential whose transaction reverted on chain never settles,
            // and a fresh payment from the same payer on that method (an
            // exhausted access key spending limit, a short balance) would most
            // likely revert too, spending the sponsor's gas each round. So
            // that method's offers are refused for the rest of the request; an
            // offer on another method is paid as before. With none the client
            // can pay now (supported, unexpired, allowed by the transport),
            // the answer is final: the Credential is refused (or, once
            // its outcome went unknown, reported as `stop` does). On a
            // resend round the sent Credential's own Challenge counts even
            // once expired, since it is resent, never paid, below.
            let challenges = if reverted_methods.is_empty() {
                challenges
            } else {
                let others: Vec<_> = challenges
                    .into_iter()
                    .filter(|challenge| {
                        !reverted_methods
                            .iter()
                            .any(|method| method == challenge.method.as_str())
                    })
                    .collect();
                let resent = |challenge: &PaymentChallenge| {
                    expired
                        && previous
                            .as_ref()
                            .is_some_and(|(id, _)| constant_time_eq(id, &challenge.id))
                };
                if !others.iter().any(|challenge| {
                    (!challenge.is_expired() || resent(challenge))
                        && exchange.check_challenge(challenge).is_ok()
                        && self
                            .provider
                            .supports(challenge.method.as_str(), challenge.intent.as_str())
                }) {
                    return self.stop(previous.take(), report, resp).await;
                }
                others
            };

            let safe_supported = challenges.iter().any(|challenge| {
                exchange.check_challenge(challenge).is_ok()
                    && self
                        .provider
                        .supports(challenge.method.as_str(), challenge.intent.as_str())
            });
            if !safe_supported {
                for challenge in challenges.iter().filter(|challenge| {
                    self.provider
                        .supports(challenge.method.as_str(), challenge.intent.as_str())
                }) {
                    if let Err(error) = exchange.check_challenge(challenge) {
                        reject(previous.take()).await?;
                        return Err(self.fail(Some(challenge.clone()), error).await);
                    }
                }
            }

            // As mppx does, a Challenge that binds another body's digest was
            // issued for another request: it is skipped before any hook or
            // Credential, so a later offer that matches is paid. A 402 that
            // answers a Credential the caller attached is never paid below, so
            // its offers are not checked and the attached payment is reported.
            let attached = attached_broadcast.is_some()
                || attached_unreadable
                || (head_credential_sent && previous.is_none());
            let sent = previous.as_ref().map(|(id, _)| id.as_str());
            let payable = |challenge: &PaymentChallenge| {
                exchange.check_challenge(challenge).is_ok()
                    && self
                        .provider
                        .supports(challenge.method.as_str(), challenge.intent.as_str())
            };
            let challenge = match select_supported_challenge(
                &challenges,
                ranking_accept.as_deref(),
                |challenge| payable(challenge) && (attached || binds_request(challenge, sent)),
                |challenges| self.provider.select_challenge(challenges),
            ) {
                Ok(challenge) => challenge.clone(),
                // Only resent below, never paid: whether its Challenge has
                // since expired is the server's to answer.
                Err(ChallengeSelectionError::Expired(challenge)) if expired => *challenge,
                Err(ChallengeSelectionError::Expired(challenge)) => {
                    reject(previous.take()).await?;
                    return Err(self.refuse_expired(*challenge).await);
                }
                Err(ChallengeSelectionError::NoSupportedChallenge(message)) => {
                    // A paid request answered with challenges the provider
                    // cannot pay is the server's final answer.
                    // Every offer the client could pay otherwise binds
                    // another body's digest.
                    // An expired offer counts: the body it binds is refused first.
                    let digest_refused = !challenges
                        .iter()
                        .all(|challenge| binds_request(challenge, sent))
                        && matches!(
                            select_supported_challenge(
                                &challenges,
                                ranking_accept.as_deref(),
                                payable,
                                |challenges| self.provider.select_challenge(challenges),
                            ),
                            Ok(_) | Err(ChallengeSelectionError::Expired(_))
                        );
                    // As mppx does, a channel open the server already received
                    // is not rolled back because the new offers bind another
                    // body: it is committed when acknowledged, and otherwise
                    // kept for the caller to reconcile.
                    let open = if digest_refused {
                        previous.take_if(|(_, pending)| {
                            pending.challenge().intent.as_str() == "session"
                                && opens_session(pending.credential())
                        })
                    } else {
                        None
                    };
                    if let Some((_, pending)) = open {
                        if !acknowledges_open(&challenges, pending.credential()) {
                            return Err(self.unacknowledged_open(pending, detail.as_deref()).await);
                        }
                        pending.commit().await.map_err(HttpError::Payment)?;
                        return Ok(resp);
                    }
                    if !paid_challenge_ids.is_empty() {
                        return self.stop(previous.take(), report, resp).await;
                    }
                    reject(previous.take()).await?;
                    if digest_refused {
                        return Err(self
                            .fail(
                                None,
                                HttpError::InvalidChallenge(
                                    "Refusing to pay a Challenge whose digest does not match \
                                     the request body."
                                        .into(),
                                ),
                            )
                            .await);
                    }
                    if let Some(error) = legacy_escape {
                        return Err(self
                            .fail(None, HttpError::InvalidChallenge(error.to_string()))
                            .await);
                    }
                    let message = with_available_methods(
                        message,
                        self.provider.accept_payment_header().as_deref(),
                    );
                    let message = with_rejection_reasons(
                        message,
                        challenges
                            .iter()
                            .filter(|challenge| {
                                !challenge.is_expired()
                                    && exchange.check_challenge(challenge).is_ok()
                                    && self.provider.supports(
                                        challenge.method.as_str(),
                                        challenge.intent.as_str(),
                                    )
                            })
                            .map(|challenge| {
                                (challenge, self.provider.rejection_reason(challenge))
                            }),
                    );
                    return Err(self
                        .fail(None, HttpError::NoSupportedChallenge(message))
                        .await);
                }
            };

            // After payment-expired only the Challenge the Credential sent pays
            // may be selected (below), and an expired Challenge is not paid. A
            // Credential goes again only while this flow keeps one, so the
            // Challenge is named only then.
            let selection = match lifecycle.dispatch(Event::Select {
                key: previous.is_some().then(|| challenge.id.clone()),
                expires: challenge.expires.clone(),
                now: OffsetDateTime::now_utc(),
            }) {
                Ok(selection) => selection.clone(),
                Err(TransitionError::Expired { .. }) => {
                    reject(previous.take()).await?;
                    return Err(self.refuse_expired(challenge).await);
                }
                Err(error) => {
                    return Err(self.fail(Some(challenge), payment_error(error)).await);
                }
            };

            // A provider's selector must not bypass transport restrictions.
            // After payment-expired nothing is paid: the Credential sent is
            // resent as it is, or the server's answer is final (below).
            let checked = if expired {
                Ok(())
            } else {
                self.check_challenge(exchange, &challenge, ranking_accept.as_deref())
            };
            if let Err(error) = checked {
                reject(previous.take()).await?;
                return Err(self.fail(Some(challenge), error).await);
            }

            // As mppx does, a 402 answering a Credential the caller attached
            // whose payment already moved funds (a Tempo push hash or Zone
            // withdrawal) is not paid: paying the new Challenge would pay
            // twice, so hand back its transaction hash to reconcile instead.
            if let Some((header, credential)) = attached_broadcast.take() {
                return Err(self
                    .attached_outcome_unknown(header, credential, resp.status())
                    .await);
            }
            if std::mem::take(&mut attached_unreadable) {
                return Ok(resp);
            }

            // As mppx does, a 402 answering a HEAD that carried a Credential is
            // final unless it offers again the Challenge of the Credential this
            // flow sent, which is resent below: it may answer a replay, so
            // paying a new Challenge could pay twice. The Credential, which
            // may still settle, is reported (mppx's `finishSent`).
            if head_credential_sent
                && previous
                    .as_ref()
                    .is_none_or(|(id, _)| !constant_time_eq(id, &challenge.id))
            {
                if previous.is_none() {
                    if let Some(attached) = attached_charge {
                        return Ok(self.report_attached(attached, resp).await);
                    }
                }
                return self.stop(previous.take(), true, resp).await;
            }

            // A 402 answering a session Credential is final unless it offers
            // that Credential's Challenge again, which is resent below: each
            // new Challenge would authorize another voucher increment for the
            // same request.
            if let Some((_, pending)) = previous.take_if(|(id, pending)| {
                pending.challenge().intent.as_str() == "session"
                    && !constant_time_eq(id, &challenge.id)
            }) {
                // As mppx does, a channel open the server did not acknowledge
                // is not dropped: it already reached the server, which can
                // still submit it, so stop for the caller to reconcile it.
                if opens_session(pending.credential()) {
                    if !acknowledges_open(&challenges, pending.credential()) {
                        return Err(self.unacknowledged_open(pending, detail.as_deref()).await);
                    }
                    pending.commit().await.map_err(HttpError::Payment)?;
                } else {
                    pending.rollback().await.map_err(HttpError::Payment)?;
                }
                return Ok(resp);
            }

            // As mppx does, after payment-expired the Credential sent is resent
            // only for the Challenge it pays (as above for a session); paying
            // any other Challenge could pay twice, so the answer is final.
            if selection.reason == Some(Reason::ResendOnly) {
                return self.stop(previous.take(), report, resp).await;
            }

            // As mppx does, the Challenge just answered, offered again, gets the
            // same Credential resent rather than a second payment. Any other
            // Challenge is a new attempt, so the previous one was refused.
            let selected_id = challenge.id.clone();
            let reused = match previous.take() {
                Some((id, pending)) if constant_time_eq(&id, &selected_id) => Some(pending),
                Some((id, pending)) => {
                    pending.rollback().await.map_err(HttpError::Payment)?;
                    unvoided_challenge_ids.remove(&id);
                    None
                }
                None => None,
            };
            // Whether the Credential sent last goes again, rather than a new one.
            let (challenge, credential, mut pending, resent) = match reused {
                Some(pending) => {
                    if is_cross_realm_proof_with_trust(
                        &challenge,
                        &payment_context.url,
                        &payment_context.headers,
                        self.provider
                            .trusted_tempo_proof_realm(&payment_context.url),
                    ) {
                        pending.rollback().await.map_err(HttpError::Payment)?;
                        return Err(self.fail(Some(challenge), HttpError::CrossRealmProof).await);
                    }
                    // payment-outcome-unknown offers no Challenge to prepare
                    // proofs for: the Credential goes again as it is, proved
                    // for the Challenge it pays as on the paid request (mppx).
                    if !resend_unknown {
                        if let Err(error) = exchange.prepare_challenge(&resp, &challenge).await {
                            pending.rollback().await.map_err(HttpError::Payment)?;
                            return Err(self.fail(Some(challenge), error).await);
                        }
                    }
                    let open_acknowledged = opens_session(pending.credential())
                        .then(|| acknowledges_open(&challenges, pending.credential()));
                    // After payment-expired the Credential is resent as it is,
                    // without asking handlers, as mppx does.
                    let override_credential = if expired {
                        None
                    } else {
                        // Like mppx's pending settlement, release the
                        // provider's hold on the Credential, which stays valid,
                        // so a callback paying through this provider does not
                        // wait on it. Only a callback that can return a
                        // Credential needs that: otherwise the Credential is
                        // resent under the hold, which keeps a session
                        // provider's concurrent payments ordered. A callback
                        // that declines gets the released Credential resent:
                        // providers offer no way to take the hold again, and
                        // one taken again could not undo a payment made while
                        // it was free.
                        if self.events.may_supply_credential() {
                            pending.release();
                        }
                        self.events
                            .emit_challenge_received(ChallengeReceivedContext {
                                challenge: pending.challenge().clone(),
                                challenges,
                            })
                            .await
                    };
                    match override_credential {
                        // Declined, or no callback: resend the same Credential.
                        // A callback that returns that Credential (a provider
                        // may sign a released open again unchanged) resends it
                        // too, rather than voiding what it sends.
                        None => (
                            pending.challenge().clone(),
                            pending.credential().clone(),
                            pending,
                            true,
                        ),
                        Some(credential) if same_credential(&credential, pending.credential()) => (
                            pending.challenge().clone(),
                            pending.credential().clone(),
                            pending,
                            true,
                        ),
                        // The callback's own Credential replaces the one sent,
                        // which is refused.
                        Some(credential) => {
                            let challenge = pending.challenge().clone();
                            // Track the replacement first, so it is settled
                            // (and its provider hold freed) on every exit.
                            let replacement = PendingPayment::new(
                                self.provider.clone(),
                                challenge.clone(),
                                credential.clone(),
                            );
                            // As mppx does, an unacknowledged open is not
                            // replaced: the server can still submit it.
                            if open_acknowledged == Some(false) {
                                // The replacement was never sent. One on the
                                // open's own channel is abandoned instead:
                                // rolling it back would forget the open.
                                if same_channel(replacement.credential(), pending.credential()) {
                                    drop(replacement);
                                } else {
                                    let _ = replacement.rollback().await;
                                }
                                return Err(self
                                    .unacknowledged_open(pending, detail.as_deref())
                                    .await);
                            }
                            // An acknowledged open stands: the replacement is
                            // a further payment.
                            let settled = if open_acknowledged == Some(true) {
                                pending.commit().await
                            } else {
                                pending.rollback().await
                            };
                            if let Err(err) = settled {
                                // The replacement was never sent. Its own
                                // failed rollback is dropped as abandoned.
                                let _ = replacement.rollback().await;
                                return Err(HttpError::Payment(err).into());
                            }
                            let pending = replacement;
                            self.events
                                .emit(ClientEvent::CredentialCreated(CredentialCreatedContext {
                                    challenge: challenge.clone(),
                                    credential: credential.clone(),
                                }))
                                .await;
                            (challenge, credential, pending, false)
                        }
                    }
                }
                None => {
                    let mut approval = match self.approve(&mut lifecycle, &challenge).await {
                        Ok(Some(approval)) => approval,
                        Ok(None) => return Ok(resp),
                        Err(error) => return Err(self.fail(Some(challenge), error).await),
                    };
                    let selected = challenge;
                    let challenge = match self
                        .provider
                        .prepare_http_payment_challenge(&selected, payment_context.clone())
                        .await
                    {
                        Ok(Some(challenge)) => challenge,
                        Ok(None) => {
                            if refreshed_after_provider_setup {
                                return Err(HttpError::Payment(MppError::InvalidConfig(
                                    "payment provider repeatedly requested a fresh HTTP challenge"
                                        .to_owned(),
                                ))
                                .into());
                            }
                            refreshed_after_provider_setup = true;
                            // Nothing was created or sent: the round starts over.
                            lifecycle.restart_round().map_err(payment_error)?;
                            paid_challenge_ids.clear();
                            unvoided_challenge_ids.clear();
                            head_credential_sent = false;
                            resp = exchange
                                .send(retry.try_clone().ok_or(HttpError::CloneFailed)?)
                                .await
                                .map_err(FlowError::Send)?;
                            continue;
                        }
                        Err(err) => {
                            return Err(self.fail(Some(selected), HttpError::Payment(err)).await);
                        }
                    };
                    // The callback allowed the selected Challenge, not other
                    // terms preparation replaced it with.
                    if !challenge.is_same_payment(&selected) {
                        approval = match self.approve(&mut lifecycle, &challenge).await {
                            Ok(Some(approval)) => approval,
                            Ok(None) => return Ok(resp),
                            Err(error) => return Err(self.fail(Some(challenge), error).await),
                        };
                    }
                    if is_cross_realm_proof_with_trust(
                        &challenge,
                        &payment_context.url,
                        &payment_context.headers,
                        self.provider
                            .trusted_tempo_proof_realm(&payment_context.url),
                    ) {
                        return Err(self.fail(Some(challenge), HttpError::CrossRealmProof).await);
                    }
                    // Preparation may replace the challenge. Recheck before creating
                    // a credential, including the charge-only owned transport's limit.
                    if let Err(error) =
                        self.check_challenge(exchange, &challenge, ranking_accept.as_deref())
                    {
                        return Err(self.fail(Some(challenge), error).await);
                    }
                    if !binds_request(&challenge, None) {
                        return Err(self
                            .fail(
                                Some(challenge),
                                HttpError::InvalidChallenge(
                                    "Refusing to pay a Challenge whose digest does not match the request body."
                                        .into(),
                                ),
                            )
                            .await);
                    }
                    if let Err(error) = exchange.prepare_challenge(&resp, &challenge).await {
                        return Err(self.fail(Some(challenge), error).await);
                    }
                    paid_challenge_ids.insert(challenge.id.clone());
                    // A Credential that was sent and not voided may already
                    // pay this Challenge.
                    if !unvoided_challenge_ids.insert(challenge.id.clone()) {
                        self.events
                            .emit(ClientEvent::PaymentFailed(PaymentFailedContext {
                                challenge: Some(challenge),
                                error: "payment retry returned a previously paid challenge"
                                    .to_string(),
                                reason: None,
                            }))
                            .await;
                        return Ok(resp);
                    }

                    let override_credential = self
                        .events
                        .emit_challenge_received(ChallengeReceivedContext {
                            challenge: challenge.clone(),
                            challenges,
                        })
                        .await;

                    let credential = match override_credential {
                        Some(credential) => credential,
                        None => {
                            // The client signs its own Credential only where
                            // the lifecycle allows it.
                            if let Err(error) = advance(&mut lifecycle, Event::Create) {
                                return Err(self.fail(Some(challenge), error).await);
                            }
                            // A Zone withdrawal still settling is resumed for
                            // this challenge, not paid again.
                            let paid = approval
                                .run(pin!(super::provider::resume_pending_settlement(
                                    self.max_payment_retries,
                                    || {
                                        self.provider
                                            .pay_with_context(&challenge, payment_context.clone())
                                    },
                                )))
                                .await;
                            match paid {
                                Ok(credential) => credential,
                                Err(err) => {
                                    return Err(self
                                        .fail(Some(challenge), HttpError::Payment(err))
                                        .await);
                                }
                            }
                        }
                    };

                    let pending = PendingPayment::new(
                        self.provider.clone(),
                        challenge.clone(),
                        credential.clone(),
                    );

                    self.events
                        .emit(ClientEvent::CredentialCreated(CredentialCreatedContext {
                            challenge: challenge.clone(),
                            credential: credential.clone(),
                        }))
                        .await;
                    (challenge, credential, pending, false)
                }
            };

            let auth_header = match authorization_value(&credential) {
                Ok(auth_header) => auth_header,
                Err(err) => {
                    let err = self.fail(Some(challenge), err).await;
                    pending.rollback().await.map_err(HttpError::Payment)?;
                    return Err(err);
                }
            };

            let Some(mut paid) = retry.try_clone() else {
                pending.rollback().await.map_err(HttpError::Payment)?;
                return Err(HttpError::CloneFailed.into());
            };
            // The challenge came from the final URL of any same-origin redirect,
            // so that is where the credential goes.
            *paid.url_mut() = resp.url().clone();
            crate::client::set_payment_credential(
                paid.headers_mut(),
                crate::client::payment_credential_header_name(&challenge),
                auth_header,
            );

            // The Credential goes out only where the lifecycle allows it, new or
            // sent again, and counts as a round.
            if let Err(error) = advance(
                &mut lifecycle,
                Event::Send {
                    key: Some(challenge.id.clone()),
                    resent,
                },
            ) {
                let err = self.fail(Some(challenge), error).await;
                pending.rollback().await.map_err(HttpError::Payment)?;
                return Err(err);
            }

            // Cancelled while the exchange waits with nothing in flight, the
            // Credential is released as unused, as after an unsent failure.
            let unsent_on_drop = self
                .waiting
                .clone()
                .filter(|_| !already_settled(&credential));
            pending.roll_back_if_dropped_while(unsent_on_drop);
            let sent = exchange.send(paid).await;
            pending.roll_back_if_dropped_while(None);
            head_credential_sent = head;
            if sent.is_err() {
                // Nothing answered the Credential. The flow ends here, so this only
                // keeps the lifecycle's state true.
                let _ = lifecycle.dispatch(Event::Failed);
            }
            resp = match sent {
                Ok(resp) => resp,
                Err(err) if exchange.unsent() && !already_settled(&credential) => {
                    // The Credential never left: release it as unused. A hash
                    // or Zone Credential's payment is already on chain, so it
                    // takes the unknown-outcome path below and is never released.
                    self.events
                        .emit(ClientEvent::PaymentFailed(PaymentFailedContext {
                            challenge: Some(challenge),
                            error: err.to_string(),
                            reason: None,
                        }))
                        .await;
                    pending.rollback().await.map_err(HttpError::Payment)?;
                    return Err(FlowError::Send(err));
                }
                Err(err) => {
                    let reason = outcome_unknown(None, &challenge, &credential);
                    self.events
                        .emit(ClientEvent::PaymentFailed(PaymentFailedContext {
                            challenge: Some(challenge),
                            error: err.to_string(),
                            reason,
                        }))
                        .await;
                    // The request may have reached the server even though its
                    // response was lost. Preserve optimistic provider state
                    // until a later challenge can reconcile it, while
                    // releasing any delivery lease held by the provider.
                    drop(pending);
                    return Err(FlowError::Send(err));
                }
            };

            let session = challenge.intent.as_str() == "session";
            if session && resp.url().origin() != payment_context.url.origin() {
                // The credential may have been applied before the redirect.
                drop(pending);
                return Err(self
                    .fail(Some(challenge), session_response_origin_mismatch())
                    .await);
            }
            let status = resp.status();
            let receipt = paid_receipt(&resp, &challenge, &credential);
            let session_receipt_valid = !session || receipt.is_some();
            if status.is_success() {
                #[cfg(feature = "forward-proxy")]
                bind_stream(&mut resp, &challenge, &credential);
                let amount = self.charged(&payment_context, &challenge, receipt.as_ref(), session);
                let funding_currency = self.provider.funding_currency(&challenge);
                self.events
                    .emit(ClientEvent::PaymentResponse(PaymentResponseContext {
                        challenge,
                        credential,
                        status,
                        url: payment_context.url.clone(),
                        receipt: receipt.map(Box::new),
                        amount,
                        funding_currency,
                    }))
                    .await;
                if session_receipt_valid {
                    pending.commit().await.map_err(HttpError::Payment)?;
                } else {
                    drop(pending);
                }
                return Ok(resp);
            }

            // A durable session may outlive the server-side channel record.
            // Invalidate that local channel and retry the original unpaid
            // request once through the normal 402 flow so a fresh channel can
            // be opened without surfacing a recoverable 410 to the caller.
            if status == StatusCode::GONE && challenge.intent.as_str() == "session" {
                pending.invalidate().await.map_err(HttpError::Payment)?;
                if retried_stale_session {
                    return Ok(resp);
                }
                retried_stale_session = true;
                paid_challenge_ids.clear();
                unvoided_challenge_ids.clear();
                head_credential_sent = false;
                resp = exchange
                    .send(retry.try_clone().ok_or(HttpError::CloneFailed)?)
                    .await
                    .map_err(FlowError::Send)?;
                continue;
            }

            let has_receipt = resp.headers().contains_key("payment-receipt");

            // The credential was spent but the server failed, so the payment
            // may have settled. Report it like mppx before any fallible state
            // transition, and still return the response so callers can inspect
            // it. The request is not retried.
            if status.is_server_error() {
                let reason = outcome_unknown(Some(status.as_u16()), &challenge, &credential);
                self.events
                    .emit(ClientEvent::PaymentFailed(PaymentFailedContext {
                        challenge: Some(challenge),
                        error: format!("payment outcome unknown: paid request returned {status}"),
                        reason,
                    }))
                    .await;
                if has_receipt && session_receipt_valid {
                    pending.commit().await.map_err(HttpError::Payment)?;
                } else {
                    // Like a lost response, an unknown outcome must not roll
                    // back state the server may already have accepted.
                    drop(pending);
                }
                return Ok(resp);
            }

            // A hash or Zone credential's payment is already on chain: paying
            // a new challenge for the same request would pay twice, so its
            // answer is final.
            let settled = already_settled(&credential);
            // A 402 that ends the round, as the answer to a push payment that
            // already moved funds or to the last Credential, is classified by the
            // lifecycle, which remembers payment-outcome-unknown. As mppx does,
            // the answer to the last round is read within a bound: it may be
            // payment-outcome-unknown, which leaves the payment to reconcile, as
            // does any 402 or error once it answered. A 402 with a Receipt says
            // nothing more.
            let ended = if status == StatusCode::PAYMENT_REQUIRED
                && (settled || !lifecycle.state().rounds_left())
            {
                let mut problem = None;
                if !has_receipt && !lifecycle.state().unknown && !lifecycle.state().rounds_left() {
                    let read;
                    (resp, read) = read_problem_type(resp).await;
                    problem = problem_kind(&read);
                }
                Some(advance(
                    &mut lifecycle,
                    Event::Challenge {
                        problem,
                        broadcast: settled,
                    },
                )?)
            } else {
                None
            };
            let unknown = lifecycle.state().unknown;
            if has_receipt {
                if session_receipt_valid {
                    pending.commit().await.map_err(HttpError::Payment)?;
                } else {
                    drop(pending);
                }
                unvoided_challenge_ids.insert(challenge.id.clone());
            } else if status == StatusCode::PAYMENT_REQUIRED
                && !settled
                && lifecycle.state().rounds_left()
            {
                // Settled by the next round: resent if it offers this
                // Challenge again, refused otherwise. Keyed by the prepared
                // Challenge the Credential answers, which preparation may
                // have given a different ID from the one selected.
                previous = Some((challenge.id.clone(), pending));
                continue;
            } else {
                unvoided_challenge_ids.remove(&challenge.id);
                // So is a bodiless 402 answering a paid HEAD (mppx's `stop`).
                let report = !settled
                    && ((unknown && status.is_client_error())
                        || (head_credential_sent && status == StatusCode::PAYMENT_REQUIRED));
                if report {
                    let challenge = paid_challenge(&challenge, &credential);
                    let reason = outcome_unknown(Some(status.as_u16()), &challenge, &credential);
                    resp = self.report_unknown(challenge, reason, resp).await;
                }
                // A payment whose outcome is unknown, or reported as such, may
                // still settle: its provider state is kept, as for a 5xx.
                if unknown || report {
                    drop(pending);
                } else {
                    pending.rollback().await.map_err(HttpError::Payment)?;
                }
                if report {
                    return Ok(resp);
                }
            }

            if settled {
                // As mppx does, a 402 offering a Challenge this client could
                // pay in another round is not paid: the push payment already
                // moved funds, so hand back its transaction hash to reconcile
                // instead. So does payment-outcome-unknown, which offers none.
                // So is payment-outcome-unknown answering the last round, read
                // above. Any other 402 without one, or after the last round, is
                // the server's final answer.
                let mut refused = unknown && status == StatusCode::PAYMENT_REQUIRED;
                if ended
                    .as_ref()
                    .is_some_and(|ended| ended.reason == Some(Reason::Broadcast))
                {
                    refused = self.offers_payable_challenge(&resp);
                    if !refused {
                        let problem;
                        (resp, problem) = read_problem_type(resp).await;
                        refused = outcome_unknown_problem(&problem);
                    }
                }
                if refused {
                    let error = HttpError::Payment(MppError::PaymentOutcomeUnknown {
                        transaction_hash: credential
                            .payload
                            .get("hash")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_owned(),
                    });
                    let reason = outcome_unknown(Some(status.as_u16()), &challenge, &credential);
                    self.events
                        .emit(ClientEvent::PaymentFailed(PaymentFailedContext {
                            challenge: Some(challenge),
                            error: error.to_string(),
                            reason,
                        }))
                        .await;
                    return Err(error.into());
                }
                // A paid HEAD's bodiless 402 is reported, as above.
                if head_credential_sent && status == StatusCode::PAYMENT_REQUIRED {
                    let challenge = paid_challenge(&challenge, &credential);
                    let reason = outcome_unknown(Some(status.as_u16()), &challenge, &credential);
                    return Ok(self.report_unknown(challenge, reason, resp).await);
                }
                return Ok(resp);
            }

            // Any other completed HTTP response is the application's answer,
            // not a payment flow error. Match MPPx by returning non-402
            // responses and the final 402 without emitting `payment.failed`.
            if status != StatusCode::PAYMENT_REQUIRED || !lifecycle.state().rounds_left() {
                return Ok(resp);
            }
        }

        // With no paid round allowed, a bodiless 402 answering a HEAD that
        // carried the caller's charge Credential reports it (mppx's `stop`).
        if head_credential_sent && resp.status() == StatusCode::PAYMENT_REQUIRED {
            if let Some(attached) = attached_charge {
                return Ok(self.report_attached(attached, resp).await);
            }
        }
        Ok(resp)
    }

    /// Whether `resp` offers a Challenge the provider supports.
    fn offers_payable_challenge(&self, resp: &Response) -> bool {
        parse_payable_challenges(
            resp.headers()
                .get_all(WWW_AUTHENTICATE)
                .iter()
                .map(|v| v.as_bytes()),
        )
        .into_iter()
        .flatten()
        .any(|challenge| {
            self.provider
                .supports(challenge.method.as_str(), challenge.intent.as_str())
        })
    }

    /// Reports a Credential the caller attached whose payment already moved
    /// funds, answered by a 402 with `status`, and returns the error carrying
    /// its transaction hash.
    async fn attached_outcome_unknown<E>(
        &self,
        header: String,
        credential: PaymentCredential,
        status: StatusCode,
    ) -> FlowError<E> {
        let transaction_hash = broadcast_hash(&credential).unwrap_or_default();
        let error = HttpError::Payment(MppError::PaymentOutcomeUnknown {
            transaction_hash: transaction_hash.clone(),
        });
        self.events
            .emit(ClientEvent::PaymentFailed(PaymentFailedContext {
                challenge: Some(echoed_challenge(&credential)),
                error: error.to_string(),
                reason: Some(PaymentFailureReason::OutcomeUnknown {
                    status: Some(status.as_u16()),
                    credential: header,
                    transaction_hash: Some(transaction_hash),
                }),
            }))
            .await;
        error.into()
    }

    /// Reports a Credential whose payment may still settle, answered by
    /// `resp`, as mppx's `finishSent`, and returns `resp`.
    async fn report_unknown(
        &self,
        challenge: PaymentChallenge,
        reason: Option<PaymentFailureReason>,
        resp: Response,
    ) -> Response {
        self.events
            .emit(ClientEvent::PaymentFailed(PaymentFailedContext {
                challenge: Some(challenge),
                error: MppError::UnknownPaymentOutcome { reference: None }.to_string(),
                reason,
            }))
            .await;
        resp
    }

    /// Reports a charge Credential the caller attached, answered by `resp`,
    /// whose payment may still settle, and returns `resp`.
    async fn report_attached(
        &self,
        (header, credential): (String, PaymentCredential),
        resp: Response,
    ) -> Response {
        let reason = PaymentFailureReason::OutcomeUnknown {
            status: Some(resp.status().as_u16()),
            credential: header,
            transaction_hash: broadcast_hash(&credential),
        };
        self.report_unknown(echoed_challenge(&credential), Some(reason), resp)
            .await
    }

    /// Ends the request with `resp` once it answered the Credential
    /// `previous` sent, as mppx's `stop`: that Credential is reported when
    /// its payment may still settle (`report`): once payment-outcome-unknown
    /// answered it, or for a paid HEAD, whose 402 has no body to say why. Its
    /// provider state is then kept, as for a 5xx; otherwise it is refused.
    async fn stop<E>(
        &self,
        previous: Option<(String, PendingPayment<P>)>,
        report: bool,
        mut resp: Response,
    ) -> Result<Response, FlowError<E>> {
        if let Some((_, pending)) = previous.as_ref().filter(|_| report) {
            let credential = pending.credential().clone();
            let challenge = paid_challenge(pending.challenge(), &credential);
            let reason = outcome_unknown(Some(resp.status().as_u16()), &challenge, &credential);
            resp = self.report_unknown(challenge, reason, resp).await;
        }
        if report {
            drop(previous);
        } else {
            reject(previous).await?;
        }
        Ok(resp)
    }

    /// Leave to pay `challenge` from the caller's `on_challenge` callback, or
    /// `None` when it declines.
    async fn approve(
        &self,
        lifecycle: &mut PaymentLifecycle,
        challenge: &PaymentChallenge,
    ) -> Result<Option<Approval>, HttpError> {
        let callback = self.events.on_challenge.as_ref();
        on_challenge::approve(callback, self.provider, lifecycle, challenge)
            .await
            .map_err(HttpError::Payment)
    }

    /// Neither provider selection nor preparation can expand transport or
    /// request permissions, or replace an offer with an unsupported/expired one.
    fn check_challenge<X: Exchange>(
        &self,
        exchange: &X,
        challenge: &PaymentChallenge,
        ranking_accept: Option<&str>,
    ) -> Result<(), HttpError> {
        exchange.check_challenge(challenge)?;
        select_supported_challenge(
            std::slice::from_ref(challenge),
            ranking_accept,
            |challenge| {
                self.provider
                    .supports(challenge.method.as_str(), challenge.intent.as_str())
            },
            |candidates| candidates.first().copied(),
        )
        .map(|_| ())
        .map_err(|error| match error {
            ChallengeSelectionError::Expired(challenge) => {
                HttpError::Payment(expired_payment_error(&challenge))
            }
            ChallengeSelectionError::NoSupportedChallenge(message) => {
                HttpError::NoSupportedChallenge(message)
            }
        })
    }

    /// Sends `request` with a credential the provider prepared before any
    /// `402`. When the server asks for payment again, or no longer knows the
    /// session channel, the request is sent once more without it so the normal
    /// flow pays a freshly quoted challenge.
    async fn send_prepaid<X: Exchange>(
        &self,
        exchange: &mut Enclosed<'_, X>,
        mut request: Request,
        retry: Option<&Request>,
        context: &PaymentContext,
        challenge: PaymentChallenge,
        credential: PaymentCredential,
    ) -> Result<Prepaid, FlowError<X::Error>> {
        let Ok(header) = authorization_value(&credential) else {
            return exchange
                .send(request)
                .await
                .map(Prepaid::Unpaid)
                .map_err(FlowError::Send);
        };
        crate::client::set_payment_credential(
            request.headers_mut(),
            crate::client::payment_credential_header_name(&challenge),
            header,
        );
        self.events
            .emit(ClientEvent::CredentialCreated(CredentialCreatedContext {
                challenge: challenge.clone(),
                credential: credential.clone(),
            }))
            .await;
        // The flow pays this send with its prepaid credential, so it is marked
        // even when the flow answers no 402; the unpaid fallback below is not.
        let pays_402 = std::mem::replace(&mut exchange.1, true);
        let sent = exchange.send(request).await;
        exchange.1 = pays_402;
        let resp = match sent {
            Ok(resp) => resp,
            Err(err) => {
                let reason = outcome_unknown(None, &challenge, &credential);
                self.events
                    .emit(ClientEvent::PaymentFailed(PaymentFailedContext {
                        challenge: Some(challenge),
                        error: err.to_string(),
                        reason,
                    }))
                    .await;
                return Err(FlowError::Send(err));
            }
        };
        if challenge.intent.as_str() == "session" && resp.url().origin() != context.url.origin() {
            return Err(self
                .fail(Some(challenge), session_response_origin_mismatch())
                .await);
        }
        let status = resp.status();
        if status.is_server_error() {
            let reason = outcome_unknown(Some(status.as_u16()), &challenge, &credential);
            self.events
                .emit(ClientEvent::PaymentFailed(PaymentFailedContext {
                    challenge: Some(challenge),
                    error: format!("payment outcome unknown: paid request returned {status}"),
                    reason,
                }))
                .await;
            return Ok(Prepaid::Answered(resp));
        }
        // payment-outcome-unknown: the payment may still settle, so the
        // request is not sent again unpaid, which could pay a fresh Challenge
        // too. The Credential is reported and the answer is final, as for a 5xx.
        let (resp, problem) = if status == StatusCode::PAYMENT_REQUIRED {
            read_problem_type(resp).await
        } else {
            (resp, Problem::NONE)
        };
        if outcome_unknown_problem(&problem) {
            let reason = outcome_unknown(Some(status.as_u16()), &challenge, &credential);
            return Ok(Prepaid::Answered(
                self.report_unknown(challenge, reason, resp).await,
            ));
        }
        if status == StatusCode::PAYMENT_REQUIRED || status == StatusCode::GONE {
            if status == StatusCode::GONE {
                self.provider
                    .invalidate_payment(&challenge, &credential)
                    .await
                    .map_err(HttpError::Payment)?;
            }
            let retry = retry
                .and_then(Request::try_clone)
                .ok_or(HttpError::CloneFailed)?;
            return exchange
                .send(retry)
                .await
                .map(Prepaid::Unpaid)
                .map_err(FlowError::Send);
        }
        #[cfg(feature = "forward-proxy")]
        let mut resp = resp;
        if status.is_success() {
            #[cfg(feature = "forward-proxy")]
            bind_stream(&mut resp, &challenge, &credential);
            let receipt = paid_receipt(&resp, &challenge, &credential);
            let session = challenge.intent.as_str() == "session";
            let amount = self.charged(context, &challenge, receipt.as_ref(), session);
            let funding_currency = self.provider.funding_currency(&challenge);
            self.events
                .emit(ClientEvent::PaymentResponse(PaymentResponseContext {
                    challenge,
                    credential,
                    status,
                    url: context.url.clone(),
                    receipt: receipt.map(Box::new),
                    amount,
                    funding_currency,
                }))
                .await;
        }
        Ok(Prepaid::Answered(resp))
    }

    /// Records a paid response's receipt and returns what the request cost: a
    /// session's change in `spent` as the provider tracks it, or the amount a
    /// charge challenge asked for.
    fn charged(
        &self,
        context: &PaymentContext,
        challenge: &PaymentChallenge,
        receipt: Option<&Receipt>,
        session: bool,
    ) -> Option<u128> {
        if session {
            return receipt
                .and_then(|receipt| self.provider.record_receipt(context, challenge, receipt));
        }
        challenge
            .request
            .decode::<serde_json::Value>()
            .ok()?
            .get("amount")?
            .as_str()?
            .parse()
            .ok()
    }

    /// Stops on a session open that the server answered with a `402` without
    /// acknowledging it, as mppx's `PaymentOutcomeUnknownError` does. The
    /// open is left pending with the provider rather than rolled back: the
    /// server can still submit it, and dropping it would let the next payment
    /// sign a second open. The server's `detail`, when its answer has one, is
    /// added to the error, since it may say why the open was refused.
    async fn unacknowledged_open<E>(
        &self,
        pending: PendingPayment<P>,
        detail: Option<&str>,
    ) -> FlowError<E> {
        let challenge = pending.challenge().clone();
        let reason = outcome_unknown(
            Some(StatusCode::PAYMENT_REQUIRED.as_u16()),
            &challenge,
            pending.credential(),
        );
        drop(pending);
        let error = HttpError::Payment(MppError::SessionPaymentOutcomeUnknown {
            context: match detail.and_then(printable_detail) {
                Some(detail) => {
                    format!("the server did not acknowledge the channel open: {detail}")
                }
                None => "the server did not acknowledge the channel open".into(),
            },
        });
        self.events
            .emit(ClientEvent::PaymentFailed(PaymentFailedContext {
                challenge: Some(challenge),
                error: error.to_string(),
                reason,
            }))
            .await;
        FlowError::Payment(error)
    }

    /// Refuses a Challenge that expired before it was signed, and says so with
    /// `payment.failed`.
    async fn refuse_expired<E>(&self, challenge: PaymentChallenge) -> FlowError<E> {
        let err = HttpError::Payment(expired_payment_error(&challenge));
        let expires = challenge.expires.clone();
        self.events
            .emit(ClientEvent::PaymentFailed(PaymentFailedContext {
                challenge: Some(challenge),
                error: err.to_string(),
                reason: Some(PaymentFailureReason::PreSigningExpired { expires }),
            }))
            .await;
        err.into()
    }

    /// Emits `payment.failed` for `error` and hands it back.
    async fn fail<E>(&self, challenge: Option<PaymentChallenge>, error: HttpError) -> FlowError<E> {
        self.events
            .emit(ClientEvent::PaymentFailed(PaymentFailedContext {
                challenge,
                error: error.to_string(),
                reason: None,
            }))
            .await;
        FlowError::Payment(error)
    }
}

/// Whether two URLs name the same resource; fragments are never sent.
pub(crate) fn same_resource(a: &reqwest::Url, b: &reqwest::Url) -> bool {
    a.as_str().split('#').next() == b.as_str().split('#').next()
}

/// Whether a zero-amount Tempo proof or a Tempo session challenge names a
/// different host than the caller's request.
pub fn is_cross_realm_proof(
    challenge: &PaymentChallenge,
    url: &reqwest::Url,
    headers: &HeaderMap,
) -> bool {
    is_cross_realm_proof_with_trust(challenge, url, headers, None)
}

/// Apply an explicit caller-pinned proof realm for a known HTTP origin.
///
/// A zero-amount Tempo proof authenticates the payer at its realm, and a
/// session payment signs vouchers for it, so both are refused unless the realm
/// is the request's hostname or `trusted_realm`, as mppx does. A WebSocket
/// URL counts as HTTP; any other URL, such as an MCP resource, trusts only
/// `trusted_realm`.
pub fn is_cross_realm_proof_with_trust(
    challenge: &PaymentChallenge,
    url: &reqwest::Url,
    headers: &HeaderMap,
    trusted_realm: Option<&str>,
) -> bool {
    let requested_host = if matches!(url.scheme(), "http" | "https" | "ws" | "wss") {
        headers
            .get(HOST)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| reqwest::Url::parse(&format!("http://{value}")).ok())
            .and_then(|host| host.host_str().map(str::to_owned))
            .or_else(|| url.host_str().map(str::to_owned))
    } else {
        None
    };
    let binds_realm = challenge.method.as_str() == "tempo"
        && match challenge.intent.as_str() {
            "session" => true,
            "charge" => {
                challenge
                    .request
                    .decode::<crate::protocol::intents::ChargeRequest>()
                    .ok()
                    .and_then(|request| request.parse_amount().ok())
                    == Some(0)
            }
            _ => false,
        };
    binds_realm
        && !requested_host.is_some_and(|host| challenge.realm.eq_ignore_ascii_case(&host))
        && trusted_realm != Some(challenge.realm.as_str())
}

/// Bind event handling to the payment that produced this response.
#[cfg(feature = "forward-proxy")]
#[derive(Clone)]
pub(super) enum PaidStream {
    TempoSession(String),
    Other(String, String),
}

#[cfg(feature = "forward-proxy")]
fn bind_stream(
    response: &mut Response,
    challenge: &PaymentChallenge,
    credential: &PaymentCredential,
) {
    if challenge.method.as_str() == "tempo" && challenge.intent.as_str() == "session" {
        if let Some(channel) = credential.payload.get("channelId").and_then(|v| v.as_str()) {
            response
                .extensions_mut()
                .insert(PaidStream::TempoSession(channel.to_owned()));
        }
    } else {
        response.extensions_mut().insert(PaidStream::Other(
            challenge.method.as_str().to_owned(),
            challenge.intent.as_str().to_owned(),
        ));
    }
}

/// The receipt answering a session `credential`, when the response carries a valid one.
/// The paid response's receipt: for a session only one that matches the
/// challenge and the channel the credential paid from.
fn paid_receipt(
    resp: &Response,
    challenge: &PaymentChallenge,
    credential: &PaymentCredential,
) -> Option<Receipt> {
    if challenge.intent.as_str() == "session" {
        return session_receipt(resp, challenge, credential);
    }
    resp.headers()
        .get("payment-receipt")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| Receipt::from_response(v).ok())
}

fn session_receipt(
    resp: &Response,
    challenge: &PaymentChallenge,
    credential: &PaymentCredential,
) -> Option<Receipt> {
    resp.headers()
        .get("payment-receipt")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| Receipt::from_response(v).ok())
        .filter(|receipt| {
            receipt.is_success()
                && session_receipt_within_authorization(receipt, credential)
                && receipt.method == challenge.method
                && receipt
                    .extensions
                    .get("challengeId")
                    .and_then(|v| v.as_str())
                    == Some(challenge.id.as_str())
                && credential
                    .payload
                    .get("channelId")
                    .and_then(|v| v.as_str())
                    .is_some_and(|id| receipt.reference.eq_ignore_ascii_case(id))
        })
}

/// Remote receipt accounting cannot exceed the voucher sent on this request.
fn session_receipt_within_authorization(receipt: &Receipt, credential: &PaymentCredential) -> bool {
    let amount = |value: &serde_json::Value| value.as_str()?.parse::<u128>().ok();
    let Some(spent) = receipt.extensions.get("spent") else {
        return true;
    };
    let Some(spent) = amount(spent) else {
        return false;
    };
    let Some(authorized) = credential.payload.get("cumulativeAmount").and_then(amount) else {
        return false;
    };
    if spent > authorized {
        return false;
    }
    receipt
        .extensions
        .get("acceptedCumulative")
        .is_none_or(|value| {
            amount(value).is_some_and(|accepted| spent <= accepted && accepted <= authorized)
        })
}

/// Whether the Credential's payment settled before it was sent, as a push-mode
/// Tempo charge whose transaction the client already broadcast or a Zone
/// withdrawal: releasing it would lose a payment that can still be presented,
/// and a retry would pay again.
pub(crate) fn already_settled(credential: &PaymentCredential) -> bool {
    matches!(
        credential.payload.get("type").and_then(|v| v.as_str()),
        Some("hash" | "zone")
    )
}

/// The transaction hash of a Tempo charge Credential whose payment settled
/// before it was sent ([`already_settled`]).
fn broadcast_hash(credential: &PaymentCredential) -> Option<String> {
    if credential.challenge.method.as_str() != "tempo"
        || credential.challenge.intent.as_str() != "charge"
        || !already_settled(credential)
    {
        return None;
    }
    credential
        .payload
        .get("hash")
        .and_then(|v| v.as_str())
        .filter(|hash| !hash.is_empty())
        .map(str::to_owned)
}

/// The first Payment credential the caller attached in `Authorization` or
/// `Payment-Authorization` whose payment already moved funds (a Tempo
/// charge's push hash or Zone withdrawal), with its `Payment` header value,
/// as mppx's `getInitialBroadcastPayment`.
fn attached_broadcast_credential(headers: &HeaderMap) -> Option<(String, PaymentCredential)> {
    attached_credential(headers, |credential| broadcast_hash(credential).is_some())
}

/// The first charge Credential the caller attached, with its `Payment`
/// header value, as mppx's `initialCharge`.
fn attached_charge_credential(headers: &HeaderMap) -> Option<(String, PaymentCredential)> {
    attached_credential(headers, |credential| {
        credential.challenge.intent.as_str() == "charge"
    })
}

/// The first readable Payment credential in `Authorization` or
/// `Payment-Authorization` that `matches`, with its `Payment` header value.
fn attached_credential(
    headers: &HeaderMap,
    matches: impl Fn(&PaymentCredential) -> bool,
) -> Option<(String, PaymentCredential)> {
    [AUTHORIZATION.as_str(), PAYMENT_AUTHORIZATION_HEADER]
        .into_iter()
        .flat_map(|name| headers.get_all(name))
        .filter_map(|value| value.to_str().ok())
        .filter_map(extract_payment_scheme)
        .find_map(|value| {
            let credential = parse_received_authorization(value).ok()?;
            matches(&credential).then(|| (value.to_owned(), credential))
        })
}

/// Whether request headers carry a Payment credential: a non-empty
/// `Payment-Authorization`, or a `Payment` scheme with a token in
/// `Authorization` (mppx's `hasPaymentCredential`).
fn carries_payment_credential(headers: &HeaderMap) -> bool {
    headers
        .get_all(PAYMENT_AUTHORIZATION_HEADER)
        .iter()
        .any(|value| !value.as_bytes().trim_ascii().is_empty())
        || headers
            .get_all(AUTHORIZATION)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|value| extract_payment_scheme(value).is_some())
}

/// Whether the caller attached a Payment Credential in `Authorization` or
/// `Payment-Authorization` that can't be read, such as one over the size
/// limit, as mppx's `hasUnreadableCredential`. A server skips a whole field
/// value over the size limit or holding bytes other than visible ASCII, so a
/// Credential in such a field counts as unreadable too.
fn attached_unreadable_credential(headers: &HeaderMap) -> bool {
    [AUTHORIZATION.as_str(), PAYMENT_AUTHORIZATION_HEADER]
        .into_iter()
        .flat_map(|name| headers.get_all(name))
        .any(|value| {
            let field_unreadable = value.len() > MAX_AUTHORIZATION_LEN || value.to_str().is_err();
            payment_schemes(&String::from_utf8_lossy(value.as_bytes()))
                .into_iter()
                .any(|member| field_unreadable || parse_received_authorization(member).is_err())
        })
}

/// The `Payment <token>` members of a comma-joined credential field value,
/// trimmed, as mppx's `Credential.paymentSchemes`: commas inside quoted
/// strings don't separate members, and no size limit applies, so a member
/// too large to parse is still found.
fn payment_schemes(value: &str) -> Vec<&str> {
    members(value)
        .filter_map(|(_, member)| {
            let member = member.trim();
            // `Payment = value` is another scheme's auth-param, not a credential.
            let token = member
                .get(..PAYMENT_SCHEME.len())
                .filter(|scheme| scheme.eq_ignore_ascii_case(PAYMENT_SCHEME))
                .map(|_| &member[PAYMENT_SCHEME.len()..])?;
            let rest = token.trim_start();
            (rest.len() < token.len() && !rest.is_empty() && !rest.starts_with('='))
                .then_some(member)
        })
        .collect()
}

/// Whether two Credentials serialize identically, so sending either is the
/// same payment.
fn same_credential(a: &PaymentCredential, b: &PaymentCredential) -> bool {
    match (serde_json::to_value(a), serde_json::to_value(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Whether `credential` opens a session channel.
pub(crate) fn opens_session(credential: &PaymentCredential) -> bool {
    credential.challenge.intent.as_str() == "session"
        && credential.payload.get("action").and_then(|v| v.as_str()) == Some("open")
}

/// Whether two session Credentials name the same channel.
fn same_channel(a: &PaymentCredential, b: &PaymentCredential) -> bool {
    let id = |credential: &PaymentCredential| {
        credential
            .payload
            .get("channelId")
            .and_then(|v| v.as_str())
            .map(str::to_ascii_lowercase)
    };
    id(a).is_some_and(|channel| id(b) == Some(channel))
}

/// Whether one of `challenges` carries a session snapshot of the channel
/// `open` opened at its amount, which acknowledges the open, as mppx's
/// `acknowledgesOpen` does.
pub(crate) fn acknowledges_open(challenges: &[PaymentChallenge], open: &PaymentCredential) -> bool {
    let field = |value: &serde_json::Value, name: &str| {
        value.get(name).and_then(|v| v.as_str()).map(str::to_owned)
    };
    let (Some(channel_id), Some(amount)) = (
        field(&open.payload, "channelId"),
        field(&open.payload, "cumulativeAmount").and_then(|v| v.parse::<u128>().ok()),
    ) else {
        return false;
    };
    challenges.iter().any(|challenge| {
        challenge.intent.as_str() == "session"
            && challenge
                .request
                .decode_value()
                .ok()
                .and_then(|request| request.pointer("/methodDetails/sessionSnapshot").cloned())
                .is_some_and(|snapshot| {
                    field(&snapshot, "channelId")
                        .is_some_and(|id| id.eq_ignore_ascii_case(&channel_id))
                        && field(&snapshot, "acceptedCumulative")
                            .and_then(|v| v.parse::<u128>().ok())
                            == Some(amount)
                })
    })
}

/// The Challenge a Credential echoes.
fn echoed_challenge(credential: &PaymentCredential) -> PaymentChallenge {
    let echo = &credential.challenge;
    let mut challenge = PaymentChallenge::new(
        echo.id.clone(),
        echo.realm.clone(),
        echo.method.clone(),
        echo.intent.clone(),
        echo.request.clone(),
    );
    challenge.expires = echo.expires.clone();
    challenge.description = echo.description.clone();
    challenge.digest = echo.digest.clone();
    challenge.opaque = echo.opaque.clone();
    challenge
}

/// The Challenge `credential` pays: `selected`, unless a handler's
/// Credential pays another offer (mppx's `credentialChallenge`).
fn paid_challenge(selected: &PaymentChallenge, credential: &PaymentCredential) -> PaymentChallenge {
    if constant_time_eq(&credential.challenge.id, &selected.id) {
        selected.clone()
    } else {
        echoed_challenge(credential)
    }
}

/// Problem type of a paid request whose payment may or may not have settled.
/// It offers no Challenge.
const PAYMENT_OUTCOME_UNKNOWN_PROBLEM: &str =
    "https://paymentauth.org/problems/payment-outcome-unknown";

/// Characters of a server's `detail` kept in an error.
const MAX_DETAIL_CHARS: usize = 200;

/// A server's problem `detail` made safe to put in an error that callers
/// print or log: ANSI escape sequences are dropped, line breaks and tabs
/// become spaces, other control and invisible formatting characters are
/// dropped, runs of spaces collapse to one, and the result is trimmed and cut
/// to [`MAX_DETAIL_CHARS`] characters with an ellipsis. `None` when nothing
/// printable is left.
fn printable_detail(detail: &str) -> Option<String> {
    let mut cleaned = String::new();
    let mut chars = detail.chars().peekable();
    while let Some(c) = chars.next() {
        let c = match c {
            // An escape sequence: CSI (ESC [ or U+009B) takes its parameter
            // and intermediate bytes and a final byte in @..~, so a stray one
            // drops no text; any other escape takes one more character.
            '\u{1b}' | '\u{9b}' => {
                if c == '\u{9b}' || chars.next_if_eq(&'[').is_some() {
                    while chars
                        .next_if(|c| ('\u{20}'..='\u{3f}').contains(c))
                        .is_some()
                    {}
                    chars.next_if(|c| ('@'..='~').contains(c));
                } else {
                    chars.next();
                }
                continue;
            }
            '\n' | '\r' | '\t' | '\u{0b}' | '\u{0c}' | '\u{85}' | '\u{2028}' | '\u{2029}' => ' ',
            c if super::challenge_selection::is_unsafe_char(c) => continue,
            c if c.is_whitespace() => ' ',
            c => c,
        };
        if !(c == ' ' && cleaned.ends_with(' ')) {
            cleaned.push(c);
        }
    }
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        return None;
    }
    if cleaned.chars().count() <= MAX_DETAIL_CHARS {
        return Some(cleaned.to_owned());
    }
    let mut cut: String = cleaned.chars().take(MAX_DETAIL_CHARS).collect();
    cut.truncate(cut.trim_end().len());
    cut.push('…');
    Some(cut)
}

/// Whether `problem`, read whole, is payment-outcome-unknown.
fn outcome_unknown_problem(problem: &Problem) -> bool {
    matches!(
        problem,
        Problem::Read { problem_type: Some(problem_type), .. }
            if problem_type == PAYMENT_OUTCOME_UNKNOWN_PROBLEM
    )
}

impl Problem {
    /// A document read whole with no problem type.
    const NONE: Self = Self::Read {
        problem_type: None,
        detail: None,
    };

    /// The server's `detail`, when the document was read whole and has a
    /// non-empty one.
    fn detail(&self) -> Option<&str> {
        match self {
            Self::Read { detail, .. } | Self::Reverted { detail } => detail.as_deref(),
            Self::Unread => None,
        }
    }
}

/// Bytes of a problem document read to find its type, as mppx bounds a paid
/// retry's error body (`maxErrorBodyBytes` in `bufferErrorBody`).
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// How long reading that document may take, as in mppx (`errorBodyTimeoutMs`).
const ERROR_BODY_TIMEOUT: Duration = Duration::from_secs(2);

/// What a 402's body says about the Credential it answers.
enum Problem {
    /// Read whole: its problem type and `detail`, if it is a problem document
    /// with them.
    Read {
        problem_type: Option<String>,
        detail: Option<String>,
    },
    /// Read whole: verification-failed reporting the Credential's transaction
    /// reverted on chain ([`crate::error::reports_reverted_transaction`]),
    /// with its `detail`.
    Reverted { detail: Option<String> },
    /// Larger than [`MAX_ERROR_BODY_BYTES`], still arriving after
    /// [`ERROR_BODY_TIMEOUT`], or cut off by a read error.
    Unread,
}

/// The problem type of a response that is an `application/problem+json`
/// document, read within mppx's size and time bound. The response is rebuilt
/// so the caller still gets its whole body: the bytes read, then the rest of
/// the stream, or the error that cut it off. Any other response is returned
/// untouched.
async fn read_problem_type(mut resp: Response) -> (Response, Problem) {
    use reqwest::ResponseBuilderExt;

    let is_problem = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .to_ascii_lowercase()
                .contains("application/problem+json")
        });
    if !is_problem {
        return (resp, Problem::NONE);
    }
    let mut builder = http_types::Response::builder()
        .status(resp.status())
        .version(resp.version())
        .url(resp.url().clone());
    if let Some(extensions) = builder.extensions_mut() {
        extensions.extend(std::mem::take(resp.extensions_mut()));
    }
    if let Some(slot) = builder.headers_mut() {
        *slot = resp.headers().clone();
    }
    let started = std::time::Instant::now();
    // Timed only once a read has to wait, so a body already here starts no thread.
    let mut deadline: Option<Deadline> = None;
    let mut read = Vec::new();
    // `None` once the body ended; otherwise what follows the bytes read.
    let rest = loop {
        let next = {
            let mut chunk = std::pin::pin!(resp.chunk());
            std::future::poll_fn(|cx| match chunk.as_mut().poll(cx) {
                Poll::Ready(next) => Poll::Ready(Some(next)),
                Poll::Pending
                    if deadline
                        .get_or_insert_with(|| {
                            Deadline::after(ERROR_BODY_TIMEOUT.saturating_sub(started.elapsed()))
                        })
                        .poll_elapsed(cx) =>
                {
                    Poll::Ready(None)
                }
                Poll::Pending => Poll::Pending,
            })
            .await
        };
        match next {
            Some(Ok(Some(chunk))) => {
                read.extend_from_slice(&chunk);
                if read.len() > MAX_ERROR_BODY_BYTES {
                    break Some(Ok(()));
                }
            }
            Some(Ok(None)) => break None,
            Some(Err(error)) => break Some(Err(error)),
            // Still arriving after the deadline.
            None => break Some(Ok(())),
        }
    };
    // Ends the deadline's thread now rather than when it would have passed.
    drop(deadline);
    let (body, problem) = match rest {
        None => {
            let document = serde_json::from_slice::<serde_json::Value>(&read).ok();
            let member = |name: &str| {
                document
                    .as_ref()
                    .and_then(|document| document.get(name)?.as_str())
                    .filter(|value| !value.trim().is_empty())
                    .map(str::to_owned)
            };
            let detail = member("detail");
            let problem = if document
                .as_ref()
                .is_some_and(crate::error::reports_reverted_transaction)
            {
                Problem::Reverted { detail }
            } else {
                Problem::Read {
                    problem_type: member("type"),
                    detail,
                }
            };
            (reqwest::Body::from(read), problem)
        }
        Some(rest) => {
            let body = ReadPart {
                read: Some(bytes::Bytes::from(read)),
                rest: match rest {
                    Ok(()) => Ok(reqwest::Body::from(resp)),
                    Err(error) => Err(Some(error)),
                },
            };
            (reqwest::Body::wrap(body), Problem::Unread)
        }
    };
    let resp = match builder.body(body) {
        Ok(rebuilt) => Response::from(rebuilt),
        // Every part came from a valid response.
        Err(_) => Response::from(http_types::Response::new(reqwest::Body::from(Vec::new()))),
    };
    (resp, problem)
}

/// A deadline timed on a thread of its own rather than a Tokio timer, so a
/// runtime built without one does not panic. It has passed at once if the
/// thread cannot start. Dropping it ends the thread early.
struct Deadline {
    state: Arc<Mutex<(bool, Option<Waker>)>>,
    /// Dropped with the deadline, which wakes the thread to exit.
    _cancel: std::sync::mpsc::Sender<()>,
}

impl Deadline {
    fn after(timeout: Duration) -> Self {
        let state = Arc::new(Mutex::new((false, None::<Waker>)));
        let (cancel, cancelled) = std::sync::mpsc::channel::<()>();
        let timer = Arc::clone(&state);
        let started = std::thread::Builder::new()
            .name("mpp-error-body-deadline".to_owned())
            .spawn(move || {
                // Disconnected once the read finishes and drops the deadline.
                if cancelled.recv_timeout(timeout)
                    != Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                {
                    return;
                }
                let waker = {
                    let mut state = timer.lock().unwrap_or_else(|e| e.into_inner());
                    state.0 = true;
                    state.1.take()
                };
                if let Some(waker) = waker {
                    waker.wake();
                }
            });
        if started.is_err() {
            state.lock().unwrap_or_else(|e| e.into_inner()).0 = true;
        }
        Self {
            state,
            _cancel: cancel,
        }
    }

    /// Whether the deadline has passed; if not, `cx` is woken when it does.
    fn poll_elapsed(&self, cx: &mut std::task::Context<'_>) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !state.0 {
            state.1 = Some(cx.waker().clone());
        }
        state.0
    }
}

/// A response body read in part: the bytes read, then the rest of the body,
/// or the error that cut it off, so the caller sees that error too.
struct ReadPart {
    read: Option<bytes::Bytes>,
    rest: Result<reqwest::Body, Option<reqwest::Error>>,
}

impl http_body::Body for ReadPart {
    type Data = bytes::Bytes;
    type Error = reqwest::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(read) = this.read.take() {
            return std::task::Poll::Ready(Some(Ok(http_body::Frame::data(read))));
        }
        match &mut this.rest {
            Ok(rest) => http_body::Body::poll_frame(std::pin::Pin::new(rest), cx),
            Err(error) => std::task::Poll::Ready(error.take().map(Err)),
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        let (Some(read), Ok(rest)) = (&self.read, &self.rest) else {
            return http_body::SizeHint::default();
        };
        let read = read.len() as u64;
        let rest = http_body::Body::size_hint(rest);
        let mut hint = http_body::SizeHint::new();
        hint.set_lower(rest.lower().saturating_add(read));
        if let Some(upper) = rest.upper() {
            hint.set_upper(upper.saturating_add(read));
        }
        hint
    }
}

/// Applies `event` to `lifecycle`. The flow sends events only where the table
/// allows them, so an error is a bug in the flow, reported as a payment error.
fn advance(lifecycle: &mut PaymentLifecycle, event: Event) -> Result<State, HttpError> {
    lifecycle.dispatch(event).cloned().map_err(payment_error)
}

fn payment_error(error: TransitionError) -> HttpError {
    HttpError::Payment(error.into())
}

/// What a 402's body says about the Credential it answers, as the lifecycle reads
/// it.
fn problem_kind(problem: &Problem) -> Option<ProblemKind> {
    match problem {
        // The lifecycle ends the request on invalid-challenge, as mppx does. This
        // flow doesn't yet, so it passes the problem on as any other.
        Problem::Read { problem_type, .. } => {
            problem_type
                .as_deref()
                .map(|problem| match ProblemKind::from_type(problem) {
                    ProblemKind::InvalidChallenge => ProblemKind::Other,
                    kind => kind,
                })
        }
        // A problem document not read whole within mppx's bound may be
        // payment-expired too, so it is answered as one.
        Problem::Unread => Some(ProblemKind::PaymentExpired),
        // verification-failed, which the lifecycle reads as any other problem;
        // the flow refuses the reverted method's offers itself.
        Problem::Reverted { .. } => Some(ProblemKind::Other),
    }
}

/// Settles a previous attempt as refused: the server answered its Credential
/// with a 402 that the flow does not answer with it again.
async fn reject<P: PaymentProvider, E>(
    previous: Option<(String, PendingPayment<P>)>,
) -> Result<(), FlowError<E>> {
    if let Some((_, pending)) = previous {
        pending.rollback().await.map_err(HttpError::Payment)?;
    }
    Ok(())
}

/// The `payment.failed` reason for a credential that was sent without a
/// successful answer, or `None` when the credential cannot be serialized.
fn outcome_unknown(
    status: Option<u16>,
    challenge: &PaymentChallenge,
    credential: &PaymentCredential,
) -> Option<PaymentFailureReason> {
    let transaction_hash = (challenge.method.as_str() == "tempo"
        && challenge.intent.as_str() == "charge"
        && credential.payload.get("type").and_then(|v| v.as_str()) == Some("hash"))
    .then(|| credential.payload.get("hash").and_then(|v| v.as_str()))
    .flatten()
    .map(str::to_owned);
    Some(PaymentFailureReason::OutcomeUnknown {
        status,
        credential: format_authorization(credential).ok()?,
        transaction_hash,
    })
}

/// A paid session request answered from another origin, after a redirect the
/// caller's client followed. Its receipt must not update session state, as in
/// mppx's `SessionManager`.
fn session_response_origin_mismatch() -> HttpError {
    HttpError::Payment(MppError::InvalidConfig(
        "session response origin mismatch".into(),
    ))
}

fn authorization_value(credential: &PaymentCredential) -> Result<HeaderValue, HttpError> {
    let header = format_authorization(credential)
        .map_err(|err| HttpError::InvalidCredential(err.to_string()))?;
    HeaderValue::from_str(&header).map_err(|err| HttpError::InvalidCredential(err.to_string()))
}

#[cfg(all(test, feature = "middleware"))]
mod tests;
