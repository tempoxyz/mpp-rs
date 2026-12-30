//! The `on_challenge` callback, which decides whether a selected Challenge is
//! paid, as mppx's `onChallenge` returning `false` to decline.

use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use super::challenge_selection::expired_payment_error;
use super::payment_lifecycle::{Event, PaymentLifecycle};
use super::provider::PaymentProvider;
use super::spend::resume_only;
use crate::error::MppError;
use crate::protocol::core::PaymentChallenge;

/// What an `on_challenge` callback decided about a selected Challenge.
///
/// Set the callback with
/// [`ClientEvents::with_on_challenge`](super::ClientEvents::with_on_challenge),
/// [`ChargeClient::with_on_challenge`](super::ChargeClient::with_on_challenge),
/// `PaymentMiddleware::with_on_challenge` or `McpClient::with_on_challenge`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChallengeDecision {
    /// Pay the Challenge as usual.
    Allow,
    /// Pay nothing: HTTP clients return the server's `402` response, and MCP
    /// clients fail with [`MppError::PaymentDeclined`].
    Decline,
}

type Decision = Result<ChallengeDecision, Box<dyn Error + Send + Sync>>;
type Callback =
    dyn Fn(PaymentChallenge) -> Pin<Box<dyn Future<Output = Decision> + Send>> + Send + Sync;

/// A registered `on_challenge` callback.
#[derive(Clone)]
pub(crate) struct OnChallenge(Arc<Callback>);

impl fmt::Debug for OnChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OnChallenge")
    }
}

impl OnChallenge {
    pub(crate) fn new<F, Fut>(callback: F) -> Self
    where
        F: Fn(PaymentChallenge) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Decision> + Send + 'static,
    {
        Self(Arc::new(move |challenge| Box::pin(callback(challenge))))
    }
}

/// Leave to pay a Challenge.
pub(crate) struct Approval {
    /// The callback was not asked because the provider resumes an earlier
    /// payment, so it may only do that.
    resume_only: bool,
}

impl Approval {
    /// Runs `payment`, the provider paying the approved Challenge. Pinned by
    /// the caller, so that the large payment future is stored only once.
    pub(crate) async fn run<F: Future>(self, payment: Pin<&mut F>) -> F::Output {
        if self.resume_only {
            resume_only(payment).await
        } else {
            payment.await
        }
    }
}

/// Leave for `provider` to pay `challenge`, which `lifecycle` has selected, or
/// `None` when `callback` declines it, which ends the lifecycle. Every client
/// flow asks here before its provider does anything for the Challenge.
pub(crate) async fn approve<P: PaymentProvider>(
    callback: Option<&OnChallenge>,
    provider: &P,
    lifecycle: &mut PaymentLifecycle,
    challenge: &PaymentChallenge,
) -> Result<Option<Approval>, MppError> {
    let Some(OnChallenge(callback)) = callback else {
        return Ok(Some(Approval { resume_only: false }));
    };
    // Its funds already moved, so declining would only lose what they paid
    // for, as `LimitedProvider` does not check it again.
    if provider.resumes_payment(challenge) {
        return Ok(Some(Approval { resume_only: true }));
    }
    match callback(challenge.clone())
        .await
        .map_err(MppError::OnChallengeFailed)?
    {
        // The callback may have taken longer than the Challenge had left.
        ChallengeDecision::Allow if challenge.is_expired() => Err(expired_payment_error(challenge)),
        ChallengeDecision::Allow => Ok(Some(Approval { resume_only: false })),
        ChallengeDecision::Decline => {
            lifecycle.dispatch(Event::Decline)?;
            Ok(None)
        }
    }
}
