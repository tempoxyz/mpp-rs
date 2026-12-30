//! reqwest-middleware integration for automatic 402 handling.
//!
//! Provides `PaymentMiddleware` for use with `reqwest_middleware::ClientBuilder`.

use async_trait::async_trait;
use reqwest::{Request, Response};
use reqwest_middleware::{Middleware, Next};

use crate::client::accept_payment_policy::AcceptPaymentPolicy;
use crate::client::events::{ChallengeReceivedContext, ClientEventSubscription, ClientEvents};
use crate::client::flow::{same_resource, Exchange, FlowError, PaymentFlow};
use crate::client::on_challenge::ChallengeDecision;
use crate::client::provider::PaymentProvider;
use crate::client::DEFAULT_MAX_PAYMENT_RETRIES;
use crate::protocol::core::PaymentChallenge;

/// Middleware that automatically handles 402 Payment Required responses.
///
/// When a request returns 402, the middleware:
/// 1. Parses the challenge from the `WWW-Authenticate` header
/// 2. Calls the provider to execute the payment
/// 3. Retries the request with the credential in the `Authorization` header
///
/// Challenges that select `Payment-Authorization` are rejected before payment
/// because this middleware cannot control the underlying client's redirect policy.
///
/// A Challenge whose digest binds a body other than the one this middleware
/// receives is not paid, so add middleware that rewrites the body before it.
///
/// Only one payment flow pays a request: this middleware fails before sending
/// anything when it runs inside the send of another payment flow that could pay
/// the request, such as a second `PaymentMiddleware` later in the same chain. See
/// [`send_with_exchange`](crate::client::send_with_exchange).
///
/// Payment failures are returned as [`HttpError`](crate::client::HttpError) inside
/// [`reqwest_middleware::Error::Middleware`] and can be recovered with
/// `downcast_ref::<HttpError>()`.
///
/// # Examples
///
/// ```ignore
/// use mpp::client::{PaymentMiddleware, TempoProvider};
/// use reqwest_middleware::ClientBuilder;
///
/// let provider = TempoProvider::new(signer, "https://rpc.moderato.tempo.xyz")?;
///
/// let client = ClientBuilder::new(reqwest::Client::new())
///     .with(PaymentMiddleware::new(provider))
///     .build();
///
/// // The provider advertises `tempo/charge`; a request `Accept-Payment` header overrides it.
/// let resp = client.get("https://api.example.com/paid").send().await?;
/// ```
pub struct PaymentMiddleware<P> {
    provider: P,
    accept_payment_policy: AcceptPaymentPolicy,
    events: ClientEvents,
    max_payment_retries: usize,
    http_client: Option<reqwest::Client>,
    redirects_disabled: bool,
    require_https: Option<bool>,
}

impl<P> PaymentMiddleware<P> {
    /// Create middleware with the given provider. Defaults to
    /// [`AcceptPaymentPolicy::Always`]: the provider's `Accept-Payment`
    /// preferences are sent on requests that set none.
    pub fn new(provider: P) -> Self {
        Self {
            provider,
            http_client: None,
            redirects_disabled: false,
            require_https: None,
            accept_payment_policy: AcceptPaymentPolicy::default(),
            events: ClientEvents::default(),
            max_payment_retries: DEFAULT_MAX_PAYMENT_RETRIES,
        }
    }

    /// Use the same configured HTTP client as the middleware stack for session
    /// management requests. Without this, automatic session top-ups are disabled.
    /// Management requests use this client directly, without the middleware chain.
    /// Put required redirect, proxy, TLS, and timeout policies on this client.
    ///
    /// ```ignore
    /// let http = reqwest::Client::builder()
    ///     .redirect(reqwest::redirect::Policy::none())
    ///     .build()?;
    /// let client = reqwest_middleware::ClientBuilder::new(http.clone())
    ///     .with(PaymentMiddleware::new(provider).with_http_client(http))
    ///     .build();
    /// ```
    pub fn with_http_client(mut self, client: reqwest::Client) -> Self {
        self.http_client = Some(client);
        self
    }

    /// Declare that the client below this middleware never follows redirects,
    /// for example one built with `reqwest::redirect::Policy::none()`.
    ///
    /// The middleware cannot see the client's redirects, so by default a
    /// non-GET/HEAD request whose 402 arrives at a different URL is refused
    /// with [`HttpError::RedirectedRequest`](crate::client::HttpError::RedirectedRequest).
    /// With redirects disabled, a URL changed by inner middleware (an added
    /// signature query, a path prefix) is a rewrite, and the request is paid.
    pub fn with_redirects_disabled(mut self) -> Self {
        self.redirects_disabled = true;
        self
    }

    /// Permit provider preferences only for matching URLs, or require
    /// request-level preferences with [`AcceptPaymentPolicy::Explicit`]. `Disabled` prevents payment regardless of headers.
    pub fn with_accept_payment_policy(mut self, policy: AcceptPaymentPolicy) -> Self {
        self.accept_payment_policy = policy;
        self
    }

    /// Use an existing event registry for payment callbacks. Keeps the
    /// [`on_challenge`](Self::with_on_challenge) callback set before unless
    /// `events` has its own.
    pub fn with_events(mut self, events: ClientEvents) -> Self {
        let on_challenge = self.events.on_challenge.take();
        self.events = events;
        self.events.on_challenge = self.events.on_challenge.or(on_challenge);
        self
    }

    /// Set the callback that decides whether to pay each selected Challenge,
    /// as mppx's `onChallenge`. See [`ClientEvents::with_on_challenge`].
    pub fn with_on_challenge<F, Fut>(mut self, callback: F) -> Self
    where
        F: Fn(PaymentChallenge) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<
                Output = Result<ChallengeDecision, Box<dyn std::error::Error + Send + Sync>>,
            > + Send
            + 'static,
    {
        self.events = self.events.with_on_challenge(callback);
        self
    }

    /// Set the maximum number of payment challenge retries after the initial
    /// 402 response.
    pub fn with_max_payment_retries(mut self, max_payment_retries: usize) -> Self {
        self.max_payment_retries = max_payment_retries;
        self
    }

    /// Turn HTTPS-only mode on or off, as mppx's `requireHttps` does: the
    /// middleware then refuses to pay a `402` from a plain `http:` URL
    /// outside loopback and returns an error before anything is signed.
    /// Defaults to the `MPP_REQUIRE_HTTPS` environment variable; see
    /// [`crate::https`].
    pub fn with_require_https(mut self, enabled: bool) -> Self {
        self.require_https = Some(enabled);
        self
    }

    /// Get the event registry used by this middleware.
    pub fn events(&self) -> ClientEvents {
        self.events.clone()
    }

    /// Register a `challenge.received` callback.
    pub fn on_challenge_received<F, Fut>(&self, handler: F) -> ClientEventSubscription
    where
        F: Fn(ChallengeReceivedContext) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Option<crate::protocol::core::PaymentCredential>>
            + Send
            + 'static,
    {
        self.events.on_challenge_received(handler)
    }
}

#[async_trait]
impl<P> Middleware for PaymentMiddleware<P>
where
    P: PaymentProvider + 'static,
{
    async fn handle(
        &self,
        req: Request,
        extensions: &mut http_types::Extensions,
        next: Next<'_>,
    ) -> reqwest_middleware::Result<Response> {
        let flow = PaymentFlow {
            provider: &self.provider,
            policy: &self.accept_payment_policy,
            events: &self.events,
            max_payment_retries: self.max_payment_retries,
            waiting: None,
            require_https: self.require_https.unwrap_or_else(crate::https::required),
        };
        flow.run(
            &mut NextExchange {
                next,
                extensions,
                http_client: self.http_client.clone(),
                redirects_disabled: self.redirects_disabled,
            },
            req,
            None,
        )
        .await
        .map_err(|err| match err {
            FlowError::Payment(err) => {
                reqwest_middleware::Error::Middleware(anyhow::Error::new(err))
            }
            FlowError::Send(err) => err,
        })
    }
}

/// The rest of the middleware chain.
struct NextExchange<'a, 'b> {
    next: Next<'a>,
    http_client: Option<reqwest::Client>,
    extensions: &'b mut http_types::Extensions,
    redirects_disabled: bool,
}

impl Exchange for NextExchange<'_, '_> {
    type Error = reqwest_middleware::Error;

    fn http_client(&self) -> Option<reqwest::Client> {
        self.http_client.clone()
    }

    fn redirected(&self, request_url: &reqwest::Url, response: &Response) -> bool {
        !self.redirects_disabled && !same_resource(request_url, response.url())
    }

    async fn send(&mut self, request: Request) -> reqwest_middleware::Result<Response> {
        self.next.clone().run(request, self.extensions).await
    }
}

#[cfg(test)]
mod tests;
